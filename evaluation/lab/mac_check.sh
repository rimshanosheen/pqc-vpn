#!/usr/bin/env bash
# Mac check, for someone with a Mac. Connect the Qrypt app first, then run:
#     ./evaluation/lab/mac_check.sh
# 1. Are bytes counted correctly with the tunnel on? (25 MB down + 25 MB up)
# 2. Does anything leave the Mac outside the tunnel while connected?
# Changes no settings. Needs sudo only to watch the network card. The capture
# holds names of sites this Mac looked up: it stays in a temporary folder and is
# deleted at the end. Uses about 50 MB of the VPN server's traffic.
set -euo pipefail
cd "$(dirname "$0")/../.."
# The server the running app uses: the one address the tunnel does not carry.
SERVER=
for a in 188.166.56.32 168.144.73.113; do
  case "$(route -n get "$a" | awk '/interface:/{print $2}')" in utun*|"") ;; *) SERVER=$a; break;; esac
done
[ -n "$SERVER" ] || { echo "Can't tell which server the app uses. Is this a newer address?"; exit 1; }
IF=$(route -n get "$SERVER" | awk '/interface:/{print $2}')
TUN=$(route -n get 1.1.1.1 | awk '/interface:/{print $2}')
case "$TUN" in utun*) ;; *) echo "The tunnel is not up (traffic uses $TUN). Connect the app first."; exit 1;; esac
echo "network card $IF, tunnel $TUN, server $SERVER"
grep -rq "let physical" desktop/src-tauri/src || echo "NOTE: this checkout still counts bytes more than once (about 2x; 3-7x through the relay)"
cargo build -q -p desktop --example record_detector
sudo -v
D=$(mktemp -d); trap 'sudo rm -f "$D"/leak.pcap; rm -rf "$D"' EXIT
bytes() { netstat -ibnI "$IF" | awk 'NR==2{print $7, $10}'; }
sudo tcpdump -U -i "$IF" -s 128 -w "$D/leak.pcap" "not arp" 2>"$D/tcpdump.err" & TD=$!
target/debug/examples/record_detector --minutes 1.5 --label mac-check --out "$D/t.jsonl" >/dev/null 2>&1 & RD=$!
sleep 3; read -r i0 o0 < <(bytes)
curl -s -o /dev/null "https://speed.cloudflare.com/__down?bytes=25000000" || echo "download failed"
head -c 25000000 /dev/zero | curl -sS -m 60 -o /dev/null -w 'upload: sent %{size_upload} bytes in %{time_total} s\n' --data-binary @- "https://speed.cloudflare.com/__up" || echo "upload did not finish"
for s in example.com example.org wikipedia.org; do dscacheutil -q host -a name "$s" >/dev/null; done
# ::ffff:... is IPv4 in disguise (a network that fakes IPv6 names), not IPv6
V6=$(curl -s -6 -m 5 -o /dev/null -w '%{remote_ip}' https://www.google.com || true)
case "$V6" in ""|::ffff:*) echo "this network has no real IPv6, so IPv6 leaks are NOT tested here";; *) echo "IPv6 works while connected";; esac
wait $RD; read -r i1 o1 < <(bytes); sudo kill $TD; sleep 1
python3 - "$D/t.jsonl" $((i1-i0)) $((o1-o0)) <<'P'
import json, sys
t=[r for r in map(json.loads,open(sys.argv[1])) if r["kind"]=="tick"]; ts=[int(r["t_unix_ms"])/1e3 for r in t]
dt=[5]+[b-a for a,b in zip(ts,ts[1:])]; card=[int(x)/1e6 for x in sys.argv[2:4]]
for name,k,c in (("download","download_bytes_per_sec",card[0]),("upload","upload_bytes_per_sec",card[1])):
    app=sum(r[k]*d for r,d in zip(t,dt))/1e6
    print(f"{name}: network card {c:.0f} MB, app {app:.0f} MB, ratio {app/max(c,1e-9):.2f}  (1.0 is right, about 2 is the double count)")
P
ok=$(sudo tcpdump -nr "$D/leak.pcap" "host $SERVER" 2>/dev/null | wc -l | tr -d ' ')
[ "$ok" -gt 100 ] || { echo "CAPTURE FAILED ($ok VPN packets seen), no leak result:"; cat "$D/tcpdump.err"; exit 1; }
echo "capture works: $ok VPN packets seen"
n() { sudo tcpdump -nr "$D/leak.pcap" "not host $SERVER and ($1)" 2>/dev/null | wc -l | tr -d ' '; }
echo "packets seen outside the tunnel:"
echo "  DNS lookups (port 53):      $(n 'port 53')"
echo "  internet IPv6:              $(n 'ip6 and not net fe80::/10 and not net ff00::/8 and not net fc00::/7')"
echo "  internet IPv4, other:       $(n 'ip and not port 53 and not dst net 10.0.0.0/8 and not dst net 172.16.0.0/12 and not dst net 192.168.0.0/16 and not dst net 224.0.0.0/4 and not dst host 255.255.255.255 and not src net 224.0.0.0/4')"
echo "  (the last line includes replies to this Mac if its address is public, e.g. some campus networks)"
