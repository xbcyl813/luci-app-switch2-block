#!/bin/sh
# Independent IPv4 DNS redirection & hijack verifier for switch2-block
. /lib/functions.sh

CONF="switch2-block"

resolve_ipv4_from_dns() {
	local domain="$1"
	local dns_ip="$2"
	local raw parsed

	raw=$(nslookup "$domain" "$dns_ip" 2>&1 | tr -d '\r')
	parsed=$(echo "$raw" | awk '
		BEGIN { saw_name = 0; seen_srv_addr = 0; cnt = 0; srv = ""; err = "" }
		/^Server:[[:space:]]*/ {
			s = $0
			sub(/^Server:[[:space:]]*/, "", s)
			gsub(/[[:space:]]+$/, "", s)
			if (srv == "") srv = s
			next
		}
		/^Name:[[:space:]]*/ { saw_name = 1; next }
		/^Address([[:space:]]+[0-9]+)?:/ {
			line = $0
			sub(/^Address([[:space:]]+[0-9]+)?:[[:space:]]*/, "", line)
			if (!saw_name && !seen_srv_addr) {
				seen_srv_addr = 1
				if (line ~ /:[0-9]+([[:space:]]|$)/) {
					split(line, sarr, /[[:space:]]+/)
					if (sarr[1] != "") srv = sarr[1]
					next
				}
			}
			split(line, arr, /[[:space:]]+/)
			ip = arr[1]
			gsub(/[^0-9.]/, "", ip)
			if (ip ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) {
				if (!seen[ip]++) {
					ips = ips (cnt++ ? "," : "") ip
				}
			}
			next
		}
		/can.?t find|NXDOMAIN|SERVFAIL|REFUSED|No answer|timed out|connection refused/ {
			if (err == "") {
				e = $0
				gsub(/\|/, "/", e)
				gsub(/^[[:space:]]+|[[:space:]]+$/, "", e)
				err = e
			}
		}
		END {
			if (srv == "") srv = "UNKNOWN"
			printf "%s|%s|%s\n", ips, srv, err
		}
	')
	echo "$parsed"
}

check_ipv6_disabled() {
	local dns_ip="$1"
	local sample_domain="$2"
	local filter_aaaa aaaa_out has_ipv6

	filter_aaaa=$(uci -q get dhcp.nintendo_dns.filter_aaaa)
	aaaa_out=$(nslookup -type=AAAA "$sample_domain" "$dns_ip" 2>&1 || nslookup -q=AAAA "$sample_domain" "$dns_ip" 2>&1 || nslookup "$sample_domain" "$dns_ip" 2>&1)

	has_ipv6=$(echo "$aaaa_out" | tr -d '\r' | awk '
		BEGIN { saw_name = 0; found = 0 }
		/^Name:[[:space:]]*/ { saw_name = 1; next }
		saw_name && /^Address([[:space:]]+[0-9]+)?:/ {
			line = $0
			sub(/^Address([[:space:]]+[0-9]+)?:[[:space:]]*/, "", line)
			for (i = 1; i <= NF; i++) {
				tok = $i
				gsub(/[^0-9a-fA-F:]/, "", tok)
				if (tok ~ /([0-9a-fA-F]{0,4}:){2,}[0-9a-fA-F]{0,4}/ && tok !~ /^::1$/) {
					found = 1
				}
			}
		}
		END { print (found ? 1 : 0) }
	')

	if [ "$has_ipv6" = "1" ]; then
		echo "0"
	else
		echo "1"
	fi
}

check_single_domain() {
	local spoof_ip="$1"
	local role="$2"
	local domain="$3"
	local expected_ip res_line actual_ips server_used raw_err status detail

	if [ "$role" = "spoof" ]; then
		expected_ip="$spoof_ip"
	else
		expected_ip="127.0.0.1"
	fi

	res_line=$(resolve_ipv4_from_dns "$domain" "$spoof_ip")
	actual_ips=$(echo "$res_line" | awk -F'|' '{print $1}')
	server_used=$(echo "$res_line" | awk -F'|' '{print $2}')
	raw_err=$(echo "$res_line" | awk -F'|' '{print $3}')
	[ -z "$server_used" ] && server_used="$spoof_ip"

	if [ -z "$actual_ips" ]; then
		status="FAIL_NO_ANSWER"
		detail="${raw_err:-no A record returned}"
	elif [ "$actual_ips" = "$expected_ip" ]; then
		status="OK"
		detail="matched via ${server_used}"
	else
		status="HIJACK_OR_MISMATCH"
		detail="expected ${expected_ip}, got ${actual_ips} via ${server_used}"
	fi

	printf "ITEM|%s|%s|%s|%s|%s|%s|%s\n" "$role" "$domain" "$expected_ip" "${actual_ips:-NONE}" "$status" "$server_used" "$detail"
	[ "$status" = "OK" ] && return 0 || return 1
}

if [ "$#" -eq 3 ]; then
	check_single_domain "$1" "$2" "$3"
	exit $?
fi

config_load "$CONF"
SPOOF_IP=$(uci -q get "${CONF}.global.spoof_ip")
if [ -z "$SPOOF_IP" ]; then
	LAN_IP=$(uci -q get network.lan.ipaddr | awk '{print $1}' | awk -F'/' '{print $1}')
	if [ -n "$LAN_IP" ]; then
		PREFIX=$(echo "$LAN_IP" | awk -F'.' '{print $1"."$2"."$3}')
		LAST=$(echo "$LAN_IP" | awk -F'.' '{print $4}')
		SPOOF_IP=$([ "$LAST" = "254" ] && echo "${PREFIX}.253" || echo "${PREFIX}.254")
	fi
fi

if [ -z "$SPOOF_IP" ]; then
	echo "ERROR|MISSING_SPOOF_IP"
	exit 1
fi

TMP_S="/tmp/switch2-test-spoof.$$"
TMP_B="/tmp/switch2-test-block.$$"
: > "$TMP_S"
: > "$TMP_B"

add_s() {
	local d
	d=$(echo "$1" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
	[ -n "$d" ] && ! grep -Fxq "$d" "$TMP_S" && echo "$d" >> "$TMP_S"
}

add_b() {
	local d
	d=$(echo "$1" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
	[ -n "$d" ] && ! grep -Fxq "$d" "$TMP_S" && ! grep -Fxq "$d" "$TMP_B" && echo "$d" >> "$TMP_B"
}

config_list_foreach global spoof_domain add_s
config_list_foreach global block_domain add_b

total=0
passed=0
failed=0
bad_list=""

while read -r d; do
	[ -z "$d" ] && continue
	total=$((total + 1))
	if check_single_domain "$SPOOF_IP" "spoof" "$d"; then
		passed=$((passed + 1))
	else
		failed=$((failed + 1))
		bad_list="${bad_list:+$bad_list, }${d} [spoof->${SPOOF_IP}]"
	fi
done < "$TMP_S"

while read -r d; do
	[ -z "$d" ] && continue
	total=$((total + 1))
	if check_single_domain "$SPOOF_IP" "block" "$d"; then
		passed=$((passed + 1))
	else
		failed=$((failed + 1))
		bad_list="${bad_list:+$bad_list, }${d} [block->127.0.0.1]"
	fi
done < "$TMP_B"

sample_d=$(head -n 1 "$TMP_S")
[ -z "$sample_d" ] && sample_d=$(head -n 1 "$TMP_B")
[ -z "$sample_d" ] && sample_d="nintendo.net"
ipv6_blocked=$(check_ipv6_disabled "$SPOOF_IP" "$sample_d")

rm -f "$TMP_S" "$TMP_B"
printf "SUMMARY|%d|%d|%d|IPV6_BLOCKED=%s|%s\n" "$total" "$passed" "$failed" "$ipv6_blocked" "$bad_list"
