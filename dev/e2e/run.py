#!/usr/bin/env python3
"""End-to-end test: the real loader with the real XDP program between a
client and stand-in servers.

Two network namespaces are joined by a veth pair; the loader attaches to the
server end in generic (skb) mode. A client process in the other namespace
then plays good and bad clients, and the loader is restarted in between to
check what happens to established connections.

Run as root on Linux (dev/run.sh dev/e2e-test.sh does it in a container).
"""
import json
import os
import subprocess
import sys
import time

from harness import CLIENT_IP, CLIENT_IP6, SERVER_IP6, SRV, STATE_DIR, Client, Loader, check, in_ns, setup, summary, teardown

CONFIG = """
[java]
start_port = 25565
end_port = 25565
hosts = ["mc.e2e.test", "10.99.0.1"]

[tcp_guard]
start_port = 19132
end_port = 19132

[bedrock]
start_port = 19132
end_port = 19132
pong_from = "{pong_from}"
pong_refresh_secs = 1

[nethernet]
ice_start_port = 27020
ice_end_port = 27029

[voice]
start_port = 24454
end_port = 24454

[udp_guard]
start_port = 24500
end_port = 24500
first_byte = 255
min_size = 17

[limits]
window_secs = 2
syn_per_ip = {syn_per_ip}
status_per_ip = 3

[attack]
challenge = "{challenge}"
good_after_secs = 0

[lists]
allow = {allow}
deny = {deny}
deny_urls = {deny_urls}

[xdp]
mode = "skb"
ipv6 = "{ipv6}"
keep_state = true
state_dir = "{state_dir}"
adopt = "{adopt}"
adopt_secs = 20

[metrics]
enabled = true
addr = "127.0.0.1:1999"
poll_secs = 1

[logging]
level = "info"
"""


DEFAULTS = {"challenge": "auto", "adopt": "off", "syn_per_ip": 100, "allow": [], "deny": [], "deny_urls": [], "pong_from": "",
            "ipv6": "drop"}


def main():
    workdir, events, server = setup()
    client = Client()
    loader = Loader(os.path.abspath(sys.argv[1]), workdir, CONFIG)

    # ---- without the filter everything reaches the servers -----------------
    client.expect("tcp_raw 8080 00", "reply")
    client.expect("rak_stray", "ok")
    check("servers reachable before the filter is attached", len(events()) == 1)

    # ---- phase 1: fresh filter -------------------------------------------
    loader.start(**DEFAULTS)

    # Java
    client.expect("java_status mc.e2e.test", "ok")
    java = client.expect("java_login Steve mc.e2e.test", "ok")
    client.expect(f"echo {java}", "ok")
    java_split = client.expect("java_login Alex MC.E2E.Test. 1", "ok")
    client.expect(f"echo {java_split}", "ok")
    client.expect("java_login Bot evil.example.com", "timeout")       # host not allowed
    client.expect("java_status 203.0.113.9", "timeout")
    client.expect("java_login ThisNameIsWayTooLongForMojang mc.e2e.test", "timeout")
    client.expect("tcp_raw 25565 474554202f20485454502f312e310d0a0d0a", "timeout")  # "GET / HTTP/1.1"
    client.expect("tcp_raw 25565 fe01", "timeout")                     # legacy ping
    logins = [e for e in events() if e.startswith("java")]
    check("only valid Java clients reached the server",
          logins == ["java status mc.e2e.test", "java login mc.e2e.test Steve", "java login MC.E2E.Test. Alex"],
          str(logins))

    # status limit: 3 per ip within a window of 2s
    time.sleep(2.1)
    for _ in range(3):
        client.expect("java_status mc.e2e.test", "ok")
    client.expect("java_status mc.e2e.test", "timeout")

    # --check loads a second copy to ask the verifier, without touching the
    # filter that is running
    output = loader.run("--check", "-c", os.path.join(workdir, "config.toml"))
    check("--check reports the verdict of the kernel", "The kernel accepted the filter" in output, output)
    check("--check attaches and pins nothing", "attached" not in output and "pinned map" not in output, output)
    client.expect(f"echo {java}", "ok")

    # NetherNet signaling stand-in on the guard port
    client.expect("http 19132", "ok")
    client.expect("tcp_raw 19132 5353482d322e302d4f70656e5353480d0a", "timeout")   # "SSH-2.0-OpenSSH"
    check("only HTTP reached the guarded port", [e for e in events() if e.startswith("http")] == ["http GET"])

    # Bedrock
    client.expect("rak_ping", "ok")
    raknet = client.expect("rak_connect", "ok")
    client.expect(f"rak_data {raknet}", "ok")
    client.expect("rak_stray", "timeout")                              # game traffic without a session

    # NetherNet ICE
    ice = client.expect("ice_open", "ok")
    client.expect(f"ice_dtls {ice}", "ok")
    client.expect("ice_stray", "timeout")

    # Simple Voice Chat: authentication (29 encrypted bytes), then audio
    voice = client.expect("voice a1 29", "ok")
    client.expect(f"voice a1 120 {voice}", "ok")
    client.expect(f"voice a1 1315 {voice}", "ok")
    client.expect("voice_ping", "ok")
    client.expect(f"voice_raw {'ff' + '11' * 30} {voice}", "timeout")   # length does not match the datagram
    client.expect("voice a1 28", "timeout")                             # too short to be encrypted
    client.expect("voice_raw 0102030405060708090a0b0c0d0e0f101112", "timeout")

    # some other UDP service behind the generic guard
    guard_packet = "ff" + "11" * 30
    guarded = client.expect(f"guard {guard_packet}", "ok")
    client.expect(f"guard {guard_packet} {guarded}", "ok")
    client.expect(f"guard 0102030405060708090a0b0c0d0e0f101112 {guarded}", "timeout")   # wrong first byte
    client.expect("guard ff0102", "timeout")                                             # too short

    # unprotected ports are none of the filter's business
    client.expect("tcp_raw 8080 00", "reply")

    time.sleep(1.5)  # one metrics poll
    check("metrics: verified logins", loader.metric("minecraft_verified_connections") == 2)
    check("metrics: raknet sessions", loader.metric("minecraft_raknet_verified") == 1)
    check("metrics: ice sessions", loader.metric("minecraft_ice_verified") == 1)
    check("metrics: guard connections", loader.metric("minecraft_guard_verified") == 1)
    check("metrics: voice sessions", loader.metric("minecraft_voice_verified") == 1)
    check("metrics: voice pings", loader.metric("minecraft_voice_pings") == 1)
    check("metrics: invalid voice", loader.metric("minecraft_voice_invalid") == 3)
    check("metrics: udp guard sessions", loader.metric("minecraft_udp_guard_verified") == 1)
    check("metrics: udp guard invalid", loader.metric("minecraft_udp_guard_invalid") == 2)
    check("metrics: bad hosts", loader.metric("minecraft_bad_host") == 2)
    check("metrics: status throttled", loader.metric("minecraft_status_throttled") == 1)
    check("metrics: dropped packets", loader.metric("minecraft_dropped_packets") > 10)

    # ---- top reads the counters of the running program ------------------
    config_file = os.path.join(workdir, "config.toml")
    output = loader.run("top", "--once", "-c", config_file)
    check("top names the attachment", "veth-srv skb" in output, output)
    check("top counts the players", "players  2 java" in output, output)
    check("top shows the budgets", "java logins" in output and "udp sessions" in output, output)
    print(output, flush=True)

    # ---- phase 2: restart, state is kept (adoption is off) ---------------
    loader.stop()

    # the stopped loader left the peaks of its quiet seconds for tune
    with open(os.path.join(workdir, "peaks.json")) as f:
        day = json.load(f)["days"][-1]
    check("peaks: quiet seconds", day["quiet_secs"] >= 5 and day["flood_secs"] == 0, str(day))
    check("peaks: logins and sessions", day["peak"]["login"] >= 1 and day["peak"]["udp_session"] >= 1, str(day))
    output = loader.run("tune", "-c", config_file)
    check("tune suggests budgets", "syn_budget = " in output and "udp_session_budget = " in output, output)
    check("tune wants more than a few seconds", "without a flood so far" in output, output)
    print(output, flush=True)
    apply = in_ns(SRV, [loader.binary, "tune", "--apply", "-c", config_file],
                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    output = apply.communicate()[0]
    check("tune --apply waits for a day of peaks", apply.returncode == 2 and "waits for at least" in output, output)
    client.expect(f"echo {java}", "ok")                                # no filter in between
    output = loader.start(**DEFAULTS)
    check("pinned maps are reused", output.count("Reusing pinned map") == 8, output)
    client.expect(f"echo {java}", "ok")
    client.expect(f"echo {java_split}", "ok")
    client.expect(f"rak_data {raknet}", "ok")
    client.expect(f"ice_dtls {ice}", "ok")
    client.expect("rak_stray", "timeout")
    time.sleep(1.5)
    check("nothing had to be adopted", loader.metric("minecraft_tcp_adopted") == 0)

    # ---- phase 3: state lost, existing connections are adopted -----------
    loader.stop()
    output = loader.start(reset=True, **{**DEFAULTS, "adopt": "socket"})
    # connections and known ips are forgotten, the deny list is not
    check("state was reset", output.count("Removed pinned map") == 6 and output.count("Reusing pinned map") == 2,
          output)
    client.expect(f"echo {java}", "ok")
    client.expect(f"rak_data {raknet}", "ok")
    client.expect(f"ice_dtls {ice}", "ok")
    # the kernel has no such connection: not adopted
    client.expect("tcp_raw 25565 fe01", "timeout")
    time.sleep(1.5)
    check("metrics: tcp adopted", loader.metric("minecraft_tcp_adopted") == 1)
    check("metrics: udp adopted", loader.metric("minecraft_udp_adopted") == 2)

    # ---- phase 4: state lost, no adoption, challenge always on -----------
    loader.stop()
    loader.start(reset=True, **{**DEFAULTS, "challenge": "always", "syn_per_ip": 6})
    client.expect(f"echo {java}", "timeout")
    client.expect(f"rak_data {raknet}", "timeout")
    client.expect(f"ice_dtls {ice}", "timeout")

    # an unknown ip gets in with its SYN retransmit (after 1s) ...
    answer = client.ask("connect_time 25565")
    check("first connect of an unknown ip is delayed by the challenge",
          answer.startswith("ok") and 0.9 <= float(answer.split()[1]) <= 2.5, answer)
    # ... and is known afterwards
    answer = client.ask("connect_time 25565")
    check("known ip connects immediately", answer.startswith("ok") and float(answer.split()[1]) < 0.2, answer)
    client.expect("java_login Steve mc.e2e.test", "ok")

    # per ip SYN limit: 6 per 2s window (the kernel retries dropped SYNs
    # only after 1s, longer than the client waits)
    time.sleep(2.1)
    answer = client.ask("syn_burst 25565 12")
    check("syn limit", answer == "ok 6", answer)
    time.sleep(1.5)
    check("metrics: syn throttled", loader.metric("minecraft_syn_throttled") >= 6)
    check("metrics: challenge", loader.metric("minecraft_challenge_passed") == 1)

    # ---- phase 5: deny and allow lists ------------------------------------
    loader.stop()
    loader.start(reset=True, **{**DEFAULTS, "deny": ["10.99.0.0/24", "203.0.113.7"]})
    client.expect("java_status mc.e2e.test", "timeout")
    client.expect("rak_ping", "timeout")
    client.expect("tcp_raw 8080 00", "reply")                          # only the protected ports
    time.sleep(1.5)
    check("metrics: deny list", loader.metric("minecraft_denylist_dropped") >= 2)

    loader.stop()
    loader.start(reset=True, **{**DEFAULTS, "deny": ["10.99.1.0/24"], "allow": ["10.99.0.2"]})
    client.expect("java_status mc.e2e.test", "ok")
    # allowed ips are not inspected: what was dropped in phase 1 gets through
    client.expect("tcp_raw 19132 5353482d322e302d4f70656e5353480d0a", "reply")
    client.expect("rak_stray", "ok")
    time.sleep(1.5)
    check("metrics: allow list", loader.metric("minecraft_allowlist_passed") > 5)
    check("metrics: nothing dropped", loader.metric("minecraft_dropped_packets") == 0)

    # ---- phase 6: bans while the filter runs -----------------------------
    loader.stop()
    loader.start(reset=True, **DEFAULTS)
    java = client.expect("java_login Steve mc.e2e.test", "ok")
    client.expect("rak_ping", "ok")
    check("deny list starts empty", loader.deny("list").strip() == "")

    output = loader.deny("add", "--ttl", "3", "10.99.0.2")
    check("the ban cut the open connection", "banned 1 (1 open connections cut)" in output, output)
    client.expect(f"echo {java}", "timeout")
    client.expect("rak_ping", "timeout")
    client.expect("tcp_raw 8080 00", "reply")                          # only the protected ports
    output = loader.deny("list")
    check("the ban is listed with its remaining time", "10.99.0.2/32" in output and "s left" in output, output)
    time.sleep(2.5)
    client.expect("rak_ping", "ok")                                    # the ban expired
    check("expired bans are removed", loader.deny("list").strip() == "")

    # a ban without an end survives restarts, with and without --reset-state
    loader.deny("add", "10.99.0.0/24", "203.0.113.7")
    client.expect("rak_ping", "timeout")
    loader.stop()
    output = loader.start(**DEFAULTS)
    check("bans are kept across a restart", "2 bans kept" in output, output)
    client.expect("rak_ping", "timeout")
    loader.stop()
    loader.start(reset=True, **DEFAULTS)
    client.expect("rak_ping", "timeout")
    check("del reports what it removed", "removed 1" in loader.deny("del", "10.99.0.0/24"))
    client.expect("rak_ping", "ok")
    check("the other ban is still there", loader.deny("list").split() == ["203.0.113.7/32", "until", "removed"])

    # bans from the config file follow the config file
    loader.stop()
    loader.start(**{**DEFAULTS, "deny": ["10.99.0.2"]})
    client.expect("rak_ping", "timeout")
    check("flush leaves the config entries alone", "removed 1" in loader.deny("flush"))
    check("config entries are listed", loader.deny("list").split() == ["10.99.0.2/32", "config", "file"])
    loader.stop()
    loader.start(**DEFAULTS)
    client.expect("rak_ping", "ok")

    # ---- phase 6b: the filter answers Bedrock pings itself -----------------
    client.expect("rak_ping", "ok")
    pings_at_server = events().count("raknet ping 10.99.0.2")
    check("without the cache pings reach the server", pings_at_server > 0)
    loader.stop()
    loader.start(**{**DEFAULTS, "pong_from": "127.0.0.1:19132"})
    time.sleep(0.5)                                                    # first refresh
    check("the loader fetched the pong", "Answering Bedrock pings" in loader.output(), loader.output())
    for _ in range(5):
        client.expect("rak_ping", "ok")                                # echoed time and MOTD are checked
    check("pings of players no longer reach the server", events().count("raknet ping 10.99.0.2") == pings_at_server)
    check("the loader keeps asking the server", events().count("raknet ping 127.0.0.1") >= 1)
    raknet = client.expect("rak_connect", "ok")                        # connecting is not affected
    client.expect(f"rak_data {raknet}", "ok")
    time.sleep(1.5)
    check("metrics: pongs from the filter", loader.metric("minecraft_raknet_pongs") == 5)
    loader.stop()
    loader.start(**DEFAULTS)

    # ---- phase 7: replacing the loader without a gap ---------------------
    java = client.expect("java_login Steve mc.e2e.test", "ok")
    raknet = client.expect("rak_connect", "ok")
    prober = Client()

    def probe_during(action):
        """Garbage every 2ms for 3s while `action` runs; returns (answers, sent)."""
        prober.send("stray_burst 3")
        time.sleep(0.5)
        action()
        answer = prober.receive().split()
        return int(answer[1]), int(answer[2])

    # an ordinary restart: stop detaches, so for a moment everything passes
    # (this also shows that the probe would notice a gap)
    def restart():
        loader.stop()
        check("stop detaches the filter", Loader.detached())
        loader.start(**DEFAULTS)

    answers, sent = probe_during(restart)
    check("an ordinary restart leaves a gap", answers > 0 and sent > 500, f"({answers} of {sent} answered)")

    # hand-over: the old program keeps filtering until the new one replaces it
    def hand_over():
        loader.hand_over()
        check("the filter stays attached without a loader", Loader.attached())
        check("the old loader announces the hand-over", "Leaving the filter attached" in loader.output())
        client.expect("rak_stray", "timeout")                          # still filtering
        client.expect(f"rak_data {raknet}", "ok")
        output = loader.start(**{**DEFAULTS, "syn_per_ip": 50})        # with a changed config
        check("the new loader takes over", "took over the existing attachment" in output, output)

    answers, sent = probe_during(hand_over)
    check("a hand-over leaves no gap", answers == 0 and sent > 500, f"({answers} of {sent} answered)")
    client.expect(f"echo {java}", "ok")
    client.expect(f"rak_data {raknet}", "ok")
    client.expect("java_status mc.e2e.test", "ok")

    # a loader that dies does not take the protection with it
    def crash():
        loader.kill()
        check("the filter survives a crash of the loader", Loader.attached())
        output = loader.start(**DEFAULTS)
        check("the restarted loader takes over", "took over the existing attachment" in output, output)

    answers, sent = probe_during(crash)
    check("a crash leaves no gap", answers == 0 and sent > 500, f"({answers} of {sent} answered)")
    client.expect(f"echo {java}", "ok")

    # the filter of a dead loader can be removed by hand
    loader.kill()
    check("detach reports nothing for another interface",
          "no filter" in loader.run("detach", "-c", os.path.join(workdir, "config.toml"), "lo"))
    check("detach removes the filter",
          "detached the filter" in loader.run("detach", "-c", os.path.join(workdir, "config.toml"), "veth-srv"))
    check("the filter is gone", Loader.detached())
    client.expect("rak_stray", "ok")

    # ---- phase 8: IPv6 ---------------------------------------------------
    client6 = Client(CLIENT_IP6, SERVER_IP6)
    client6.expect("rak_stray", "ok")                                  # no filter right now

    # "drop": nothing for a protected port gets through over IPv6
    loader.start(**DEFAULTS)
    client6.expect("java_status mc.e2e.test", "timeout")
    client6.expect("rak_ping", "timeout")
    client6.expect("tcp_raw 8080 00", "reply")                         # only the protected ports
    client.expect("rak_ping", "ok")                                    # IPv4 as usual
    loader.stop()

    # "inspect": the same rules as for IPv4
    loader.start(**{**DEFAULTS, "ipv6": "inspect", "pong_from": "127.0.0.1:19132"})
    client6.expect("java_status mc.e2e.test", "ok")
    java6 = client6.expect("java_login Steve6 mc.e2e.test", "ok")
    client6.expect(f"echo {java6}", "ok")
    client6.expect("java_login Bot evil.example.com", "timeout")
    client6.expect("tcp_raw 25565 fe01", "timeout")
    client6.expect("http 19132", "ok")
    client6.expect("tcp_raw 19132 5353482d322e302d4f70656e5353480d0a", "timeout")
    client6.expect("rak_ping", "ok")                                   # answered by the server, not the cache
    raknet6 = client6.expect("rak_connect", "ok")
    client6.expect(f"rak_data {raknet6}", "ok")
    client6.expect("rak_stray", "timeout")
    ice6 = client6.expect("ice_open", "ok")
    client6.expect(f"ice_dtls {ice6}", "ok")
    client6.expect("ice_stray", "timeout")
    voice6 = client6.expect("voice b2 29", "ok")
    client6.expect(f"voice b2 120 {voice6}", "ok")
    client6.expect("voice b2 28", "timeout")
    client6.expect(f"guard {guard_packet}", "ok")
    client6.expect("guard ff0102", "timeout")
    check("IPv6 logins reached the server", "java login mc.e2e.test Steve6" in events())
    check("the IPv6 ping was answered by the server", f"raknet ping {CLIENT_IP6}" in events())
    time.sleep(1.5)
    check("metrics: pongs from the filter", loader.metric("minecraft_raknet_pongs") == 0)

    # replacing the loader keeps IPv6 connections as well
    loader.hand_over()
    loader.start(**{**DEFAULTS, "ipv6": "inspect"})
    client6.expect(f"echo {java6}", "ok")
    client6.expect(f"rak_data {raknet6}", "ok")
    client6.expect("rak_stray", "timeout")

    # banning an IPv6 network: new packets at once, open connections within a second
    loader.deny("add", "--ttl", "60", "fd99::/64")
    client6.expect("rak_ping", "timeout")
    time.sleep(1.2)
    client6.expect(f"echo {java6}", "timeout")
    client6.expect(f"rak_data {raknet6}", "timeout")
    client.expect("rak_ping", "ok")                                    # IPv4 is not affected
    output = loader.deny("list")
    check("the IPv6 ban is listed", "fd99::/64" in output and "s left" in output, output)
    check("del removes the IPv6 ban", "removed 1" in loader.deny("del", "fd99::/64"))
    client6.expect("rak_ping", "ok")

    # allow and deny entries from the config file
    loader.stop()
    loader.start(**{**DEFAULTS, "ipv6": "inspect", "deny": ["fd99::2"]})
    client6.expect("rak_ping", "timeout")
    loader.stop()
    loader.start(**{**DEFAULTS, "ipv6": "inspect", "allow": ["fd99::/64", "192.0.2.0/24"]})
    client6.expect("rak_stray", "ok")                                  # not inspected at all
    client.expect("rak_stray", "timeout")

    # deny lists fetched from a URL, banned with a lifetime
    loader.stop()
    with open(os.path.join(workdir, "proxies.txt"), "w") as f:
        f.write(f"# open proxies\n{CLIENT_IP}:1080\n198.51.100.0/24 ; a network\nnot-an-address\n")
    http = in_ns(SRV, ["python3", "-m", "http.server", "-b", "127.0.0.1", "-d", workdir, "8099"],
                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1)
    loader.start(**{**DEFAULTS, "deny_urls": ["http://127.0.0.1:8099/proxies.txt"]})
    time.sleep(1)                                                      # fetched by a thread after the start
    client.expect("java_login Steve mc.e2e.test", "timeout")
    output = loader.deny("list")
    check("the fetched list is banned", f"{CLIENT_IP}/32" in output and "198.51.100.0/24" in output
          and "s left" in output, output)
    check("the fetch is logged", "2 entries, 2 new, 1 lines skipped" in loader.output(), loader.output())
    http.kill()
    check("del lifts fetched bans", "removed 2" in loader.deny("del", CLIENT_IP, "198.51.100.0/24"))
    client.expect("java_login Steve mc.e2e.test", "ok")

    loader.stop()
    check("stop detaches the filter", Loader.detached())
    check("state is kept after exit", sorted(os.listdir(os.path.join(STATE_DIR, "v1"))) ==
          ["deny_v4", "deny_v6", "ip_table", "name_table", "pending_tcp", "pending_udp", "verified_tcp",
           "verified_udp"])
    prober.close()
    client6.close()

    client.close()
    server.kill()
    return summary()


if __name__ == "__main__":
    try:
        sys.exit(main())
    finally:
        teardown()
