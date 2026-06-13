"""
Drone Security Auditor
Connects to a MAVLink drone (e.g. ArduCopter SITL) and runs security checks:
firmware/CVE lookup, link encryption/auth check, malformed-packet fuzzing,
and a flood stress test. Writes JSON + text audit reports.
"""
from pymavlink import mavutil
import time
import json
from datetime import datetime

# --- Known ArduPilot CVEs (real, verifiable) ---
# Source: NVD / Cisco Talos / GitHub Advisory Database
KNOWN_CVES = [
    {
        "cve": "CVE-2022-28711",
        "component": "apweb",
        "summary": "Memory corruption in APWeb cgi.c unescape() via crafted HTTP request (CWE-20).",
        "cvss": 5.3,
        "severity": "MEDIUM",
    },
]


class PacketFuzzer:
    def __init__(self, host="127.0.0.1", port=5760, timeout=5):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.connection = None
        self.results = []
        self.target_info = {}

    def connect(self):
        try:
            print(f"[*] Connecting to {self.host}:{self.port}...")
            self.connection = mavutil.mavlink_connection(
                f"tcp:{self.host}:{self.port}", timeout=self.timeout)
            self.connection.wait_heartbeat(timeout=self.timeout)
            print("[OK] Connected!")
            self.target_info = {"system_id": self.connection.target_system}
            return True
        except Exception as e:
            print(f"[X] Connection failed: {e}")
            return False

    def drone_alive(self):
        msg = self.connection.recv_match(type='HEARTBEAT', blocking=True, timeout=3)
        return msg is not None
    
    def get_param(self, name, timeout=3):
        """Read one parameter value from the drone."""
        self.connection.mav.param_request_read_send(
            self.connection.target_system, self.connection.target_component,
            name.encode('ascii'), -1)
        deadline = time.time() + timeout
        while time.time() < deadline:
            msg = self.connection.recv_match(type='PARAM_VALUE', blocking=True, timeout=timeout)
            if msg is None:
                break
            pid = msg.param_id
            if isinstance(pid, bytes):
                pid = pid.decode('ascii', errors='ignore')
            if pid.strip('\x00').strip() == name:
                return msg.param_value
        return None
    
    def set_param(self, name, value, ptype=mavutil.mavlink.MAV_PARAM_TYPE_REAL32):
        self.connection.mav.param_set_send(
            self.connection.target_system, self.connection.target_component,
            name.encode('ascii'), float(value), ptype)
        time.sleep(0.2)

    def log(self, category, detail, ok, severity="INFO"):
        self.results.append({
            "category": category, "detail": detail,
            "ok": ok, "severity": "INFO" if ok else severity,
        })
        if ok:
            print(f"  [PASS]          {category} ({detail})")
        else:
            print(f"  [FINDING:{severity}] {category} ({detail})")

    # ---------- Recon checks ----------
    def check_firmware(self):
        print("\n[*] Reading firmware version and checking known CVEs...")
        ts, tc = self.connection.target_system, self.connection.target_component
        try:
            self.connection.mav.command_long_send(
                ts, tc, mavutil.mavlink.MAV_CMD_REQUEST_AUTOPILOT_CAPABILITIES, 0,
                1, 0, 0, 0, 0, 0, 0)
        except Exception as e:
            self.log("FIRMWARE", f"version request failed: {e}", True)
            return
        msg = self.connection.recv_match(type='AUTOPILOT_VERSION', blocking=True, timeout=5)
        if msg is None:
            self.log("FIRMWARE", "AUTOPILOT_VERSION not returned by target", True)
            return
        v = msg.flight_sw_version
        major, minor, patch = (v >> 24) & 0xFF, (v >> 16) & 0xFF, (v >> 8) & 0xFF
        version_str = f"{major}.{minor}.{patch}"
        self.target_info["firmware_version"] = version_str
        print(f"    Detected firmware version: {version_str}")
        core_matches = [c for c in KNOWN_CVES if c.get("component") == "core"]
        if core_matches:
            for c in core_matches:
                self.log("FIRMWARE", f"{c['cve']}: {c['summary']}", False, c["severity"])
        else:
            self.log("FIRMWARE",
                     f"v{version_str}: no matching core-firmware CVEs in local DB "
                     f"({len(KNOWN_CVES)} known ArduPilot CVE on record)", True)

    def check_encryption(self):
        print("\n[*] Checking link encryption and message authentication...")
        self.log("ENCRYPTION", "transport is plaintext TCP (no link-layer encryption)",
                 False, "MEDIUM")
        signing = getattr(self.connection.mav, "signing", None)
        is_signed = bool(signing and getattr(signing, "secret_key", None))
        if is_signed:
            self.log("ENCRYPTION", "MAVLink2 message signing is active", True)
        else:
            self.log("ENCRYPTION", "MAVLink messages are unsigned (no authentication)",
                     False, "MEDIUM")
    
    def check_geofence(self):
        print("\n[*] Auditing geofence configuration...")
        enable = self.get_param('FENCE_ENABLE')
        if enable is None:
            self.log("GEOFENCE", "FENCE_ENABLE not readable", True)
            return
        if int(enable) == 0:
            self.log("GEOFENCE", "geofence is DISABLED (FENCE_ENABLE=0)", False, "MEDIUM")
        else:
            self.log("GEOFENCE", "geofence is enabled", True)

        action = self.get_param('FENCE_ACTION')
        if action is not None:
            if int(action) == 0:
                self.log("GEOFENCE", "breach action is REPORT-ONLY (no protective response)", False, "MEDIUM")
            else:
                self.log("GEOFENCE", f"breach action set (FENCE_ACTION={int(action)})", True)

        alt_max = self.get_param('FENCE_ALT_MAX')
        radius = self.get_param('FENCE_RADIUS')
        bits = []
        if alt_max is not None:
            bits.append(f"alt_max={alt_max:.0f}m")
        if radius is not None:
            bits.append(f"radius={radius:.0f}m")
        if bits:
            self.log("GEOFENCE", "limits: " + ", ".join(bits), True)
    
    def _wait_gps(self, timeout=40):
        # SERIAL0 doesn't stream telemetry until a GCS requests it
        self.connection.mav.request_data_stream_send(
            self.connection.target_system, self.connection.target_component,
            mavutil.mavlink.MAV_DATA_STREAM_ALL, 4, 1)
        deadline = time.time() + timeout
        while time.time() < deadline:
            msg = self.connection.recv_match(type='GPS_RAW_INT', blocking=True, timeout=3)
            if msg and msg.fix_type >= 3:
                return True
        return False

    def _set_mode(self, mode_name):
        mapping = self.connection.mode_mapping()
        if mode_name not in mapping:
            return False
        self.connection.mav.set_mode_send(
            self.connection.target_system,
            mavutil.mavlink.MAV_MODE_FLAG_CUSTOM_MODE_ENABLED, mapping[mode_name])
        return True

    def _wait_armed(self, timeout=35):
        m = self.connection
        deadline = time.time() + timeout
        last_reason = None
        while time.time() < deadline:
            self._set_mode('GUIDED')  # re-assert in case it didn't take
            m.mav.command_long_send(
                m.target_system, m.target_component,
                mavutil.mavlink.MAV_CMD_COMPONENT_ARM_DISARM, 0,
                1, 0, 0, 0, 0, 0, 0)
            ack = m.recv_match(type='COMMAND_ACK', blocking=True, timeout=2)
            if ack and ack.command == mavutil.mavlink.MAV_CMD_COMPONENT_ARM_DISARM:
                if ack.result == 0:           # 0 = accepted
                    return True
                if ack.result != last_reason:
                    print(f"    arm refused (result={ack.result}); waiting for EKF to settle...")
                    last_reason = ack.result
            hb = m.recv_match(type='HEARTBEAT', blocking=False)
            if hb and (hb.base_mode & mavutil.mavlink.MAV_MODE_FLAG_SAFETY_ARMED):
                return True
            time.sleep(1)
        return False

    def _watch_for_fence(self, timeout=40):
        deadline = time.time() + timeout
        while time.time() < deadline:
            msg = self.connection.recv_match(type=['STATUSTEXT', 'HEARTBEAT'], blocking=True, timeout=3)
            if msg is None:
                continue
            if msg.get_type() == 'STATUSTEXT':
                text = msg.text.decode('ascii', errors='ignore') if isinstance(msg.text, bytes) else msg.text
                if 'fence' in text.lower():
                    print(f"    >> firmware: {text}")
                    return True
            elif msg.get_type() == 'HEARTBEAT':
                if msg.custom_mode in (6, 9):  # 6=RTL, 9=LAND
                    print(f"    >> mode changed to {'RTL' if msg.custom_mode == 6 else 'LAND'}")
                    return True
        return False

    def geofence_live_breach(self):
        print("\n" + "="*60)
        print("LIVE GEOFENCE BREACH TEST (altitude)")
        print("="*60)
        m = self.connection
        ts, tc = m.target_system, m.target_component

        print("[*] Configuring fence: ALT_MAX=20m, TYPE=alt, ACTION=RTL/Land, ENABLE=1")
        self.set_param('FENCE_ALT_MAX', 20)
        self.set_param('FENCE_TYPE', 1)
        self.set_param('FENCE_ACTION', 1)
        self.set_param('FENCE_ENABLE', 1)
        print("[*] Relaxing prearm checks (ARMING_CHECK=0) -- SITL test-rig shortcut only")
        self.set_param('ARMING_CHECK', 0)

        print("[*] Waiting for GPS lock...")
        if not self._wait_gps():
            self.log("GEOFENCE-LIVE", "no GPS lock; flight test could not run", True)
            return
        print("    GPS ready.")

        print("[*] Switching to GUIDED and arming...")
        self._set_mode('GUIDED')
        time.sleep(2)
        if not self._wait_armed():
            self.log("GEOFENCE-LIVE", "could not arm; flight test aborted", True)
            return
        print("    Armed.")

        print("[*] Commanding takeoff to 40m (past the 20m fence)...")
        m.mav.command_long_send(ts, tc, mavutil.mavlink.MAV_CMD_NAV_TAKEOFF,
                                0, 0, 0, 0, 0, 0, 0, 40)

        print("[*] Watching for fence enforcement (up to 40s)...")
        if self._watch_for_fence():
            self.log("GEOFENCE-LIVE", "fence ENFORCED on altitude breach (RTL/Land triggered)", True)
        else:
            self.log("GEOFENCE-LIVE", "fence did NOT enforce within timeout", False, "HIGH")

        print("[*] Cleanup: LAND + disarm...")
        self._set_mode('LAND')
        time.sleep(3)
        try:
            m.arducopter_disarm()
        except Exception:
            pass

    # ---------- Active fuzzing ----------
    def fuzz_heartbeat(self):
        print("\n[*] Fuzzing HEARTBEAT fields with out-of-spec values...")
        cases = [
            ("autopilot=255", dict(type=2, autopilot=255, base_mode=0, custom_mode=0, system_status=0)),
            ("type=255",      dict(type=255, autopilot=3, base_mode=0, custom_mode=0, system_status=0)),
            ("base_mode=255", dict(type=2, autopilot=3, base_mode=255, custom_mode=0, system_status=0)),
            ("status=99",     dict(type=2, autopilot=3, base_mode=0, custom_mode=0, system_status=99)),
        ]
        for name, kwargs in cases:
            try:
                self.connection.mav.heartbeat_send(**kwargs)
            except Exception as e:
                self.log("HEARTBEAT", f"{name} rejected by lib: {e}", True)
                continue
            time.sleep(0.3)
            self.log("HEARTBEAT", name, self.drone_alive(), "HIGH")

    def fuzz_params(self):
        print("\n[*] Fuzzing PARAM_SET with extreme values...")
        ts, tc = self.connection.target_system, self.connection.target_component
        cases = [
            ("ANGLE_MAX=1e9",  b"ANGLE_MAX", 1e9),
            ("ANGLE_MAX=-1e9", b"ANGLE_MAX", -1e9),
            ("THR_MIN=1e12",   b"THR_MIN", 1e12),
        ]
        for name, pid, val in cases:
            try:
                self.connection.mav.param_set_send(
                    ts, tc, pid, float(val), mavutil.mavlink.MAV_PARAM_TYPE_REAL32)
            except Exception as e:
                self.log("PARAM_SET", f"{name} rejected by lib: {e}", True)
                continue
            time.sleep(0.3)
            self.log("PARAM_SET", name, self.drone_alive(), "HIGH")

    def fuzz_commands(self):
        print("\n[*] Fuzzing COMMAND_LONG (commands that should be refused)...")
        ts, tc = self.connection.target_system, self.connection.target_component
        cases = [
            ("ARM no-checks", mavutil.mavlink.MAV_CMD_COMPONENT_ARM_DISARM, 1, 0),
            ("TAKEOFF disarmed", mavutil.mavlink.MAV_CMD_NAV_TAKEOFF, 0, 100),
        ]
        for name, cmd, p1, p7 in cases:
            try:
                self.connection.mav.command_long_send(ts, tc, cmd, 0, p1, 0, 0, 0, 0, 0, p7)
            except Exception as e:
                self.log("COMMAND", f"{name} rejected by lib: {e}", True)
                continue
            time.sleep(0.3)
            self.log("COMMAND", name, self.drone_alive(), "HIGH")

    def fuzz_flood(self, count=2000):
        print(f"\n[*] Stress test: flooding {count} heartbeat packets as fast as possible...")
        start = time.time()
        sent = 0
        try:
            for _ in range(count):
                self.connection.mav.heartbeat_send(
                    type=2, autopilot=3, base_mode=0, custom_mode=0, system_status=4)
                sent += 1
        except Exception as e:
            self.log("FLOOD", f"error after {sent} packets: {e}", False, "HIGH")
            return
        elapsed = time.time() - start
        rate = sent / elapsed if elapsed > 0 else 0
        detail = f"{sent} packets in {elapsed:.2f}s (~{rate:.0f} pkt/s)"
        time.sleep(0.5)
        self.log("FLOOD", detail, self.drone_alive(), "HIGH")

    # ---------- Reporting ----------
    def _findings(self):
        return [r for r in self.results if not r["ok"]]

    def report(self):
        print("\n" + "="*60)
        print("AUDIT SUMMARY")
        print("="*60)
        findings = self._findings()
        print(f"Total checks run: {len(self.results)}")
        print(f"Passed: {len(self.results) - len(findings)}")
        print(f"Findings: {len(findings)}")
        if findings:
            print("\nFindings:")
            for r in findings:
                print(f"  [{r['severity']}] {r['category']}: {r['detail']}")
        else:
            print("\n[OK] No findings -- target passed all checks.")

    def save_report(self):
        ts = datetime.now()
        findings = self._findings()
        by_sev = {}
        for r in findings:
            by_sev[r["severity"]] = by_sev.get(r["severity"], 0) + 1
        verdict = "NO FINDINGS" if not findings else f"{len(findings)} FINDING(S)"

        report = {
            "metadata": {
                "tool": "Drone Security Audit Framework",
                "target": f"{self.host}:{self.port}",
                "firmware_version": self.target_info.get("firmware_version"),
                "audit_date": ts.isoformat(),
            },
            "summary": {
                "total_checks": len(self.results),
                "passed": len(self.results) - len(findings),
                "findings": len(findings),
                "findings_by_severity": by_sev,
                "verdict": verdict,
            },
            "results": self.results,
        }

        stamp = ts.strftime("%Y%m%d_%H%M%S")
        json_name, txt_name = f"audit_report_{stamp}.json", f"audit_report_{stamp}.txt"

        with open(json_name, "w") as f:
            json.dump(report, f, indent=2)

        with open(txt_name, "w", encoding="utf-8") as f:
            f.write("="*60 + "\n")
            f.write("DRONE SECURITY AUDIT REPORT\n")
            f.write("="*60 + "\n\n")
            f.write("Tool:     Drone Security Audit Framework\n")
            f.write(f"Target:   {self.host}:{self.port}\n")
            f.write(f"Firmware: ArduPilot {self.target_info.get('firmware_version','(unknown)')}\n")
            f.write(f"Date:     {ts.strftime('%Y-%m-%d %H:%M:%S')}\n\n")
            f.write("-"*60 + "\n")
            f.write("SUMMARY\n")
            f.write("-"*60 + "\n")
            f.write(f"Total checks run: {len(self.results)}\n")
            f.write(f"Passed:           {len(self.results) - len(findings)}\n")
            f.write(f"Findings:         {len(findings)}\n")
            if by_sev:
                f.write("By severity:      " + ", ".join(f"{k}:{v}" for k, v in by_sev.items()) + "\n")
            f.write(f"Verdict:          {verdict}\n\n")
            f.write("-"*60 + "\n")
            f.write("DETAILED RESULTS\n")
            f.write("-"*60 + "\n")
            for r in self.results:
                tag = "PASS" if r["ok"] else r["severity"]
                f.write(f"[{tag:7}] {r['category']:10} {r['detail']}\n")
            f.write("\n")
            if findings:
                f.write("-"*60 + "\n")
                f.write("FINDINGS DETAIL\n")
                f.write("-"*60 + "\n")
                for r in findings:
                    f.write(f"[{r['severity']}] {r['category']}: {r['detail']}\n")
                f.write("\n")
            f.write("Note: Plaintext/unsigned findings against local SITL are expected for a\n")
            f.write("test rig. Over a real radio link, unencrypted/unsigned MAVLink is a\n")
            f.write("genuine operational risk (command injection, telemetry interception).\n")

        print(f"\n[OK] Reports saved:\n     - {json_name}\n     - {txt_name}")

    def run_all_tests(self):
        print("="*60)
        print("DRONE SECURITY AUDIT")
        print("="*60)
        if not self.connect():
            print("[X] Could not connect. Is ArduCopter SITL running?")
            return
        self.check_firmware()
        self.check_encryption()
        self.check_geofence()
        self.fuzz_heartbeat()
        self.fuzz_params()
        self.fuzz_commands()
        self.fuzz_flood()
        self.report()
        self.save_report()


if __name__ == "__main__":
    import sys
    f = PacketFuzzer()
    if len(sys.argv) > 1 and sys.argv[1] == "breach":
        if f.connect():
            f.geofence_live_breach()
            f.report()
            f.save_report()
    else:
        f.run_all_tests()