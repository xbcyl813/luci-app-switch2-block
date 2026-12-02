#!/bin/sh
# Switch 2 Connection Spoof & Update Blocker core management script
. /lib/functions.sh
exec 9>/var/lock/switch2-block.lock
flock -x 9

CONF="switch2-block"
CGI_DIR="/www_nintendo/cgi-bin"
CGI_FILE="$CGI_DIR/ctest"
FW_USER="/etc/firewall.user"
NFT_D_FILE="/etc/nftables.d/99-switch2-block.nft"

log_msg() {
	logger -t "switch2-block" "$1"
}

is_fw4() {
	[ -x /sbin/fw4 ] || command -v fw4 >/dev/null 2>&1
}

detect_lan_ip() {
	local ip
	ip=$(uci -q get network.lan.ipaddr | awk '{print $1}' | awk -F'/' '{print $1}')
	if [ -z "$ip" ]; then
		ip=$(ip -4 addr show br-lan 2>/dev/null | awk '/inet / {print $2}' | cut -d'/' -f1 | head -n1)
	fi
	echo "$ip"
}

detect_lan_prefix_len() {
	local raw_ip cidr plen
	raw_ip=$(uci -q get network.lan.ipaddr | awk '{print $1}')
	cidr=$(echo "$raw_ip" | awk -F'/' '{print $2}')
	case "$cidr" in
		''|*[!0-9]*)
			plen=$(ip -4 addr show br-lan 2>/dev/null | awk '/inet / {print $2}' | cut -d'/' -f2 | head -n1)
			;;
		*)
			plen="$cidr"
			;;
	esac
	if [ -z "$plen" ] || [ "$plen" -lt 8 ] || [ "$plen" -gt 30 ]; then
		plen="24"
	fi
	echo "$plen"
}

get_main_uhttpd_sec() {
	if uci -q get uhttpd.main >/dev/null 2>&1; then
		echo "main"
	elif uci -q get uhttpd.@uhttpd[0] >/dev/null 2>&1; then
		echo "@uhttpd[0]"
	else
		echo "main"
	fi
}

derive_spoof_ip() {
	local lan_ip="$1"
	[ -z "$lan_ip" ] && return
	local prefix last_octet
	prefix=$(echo "$lan_ip" | awk -F'.' '{print $1"."$2"."$3}')
	last_octet=$(echo "$lan_ip" | awk -F'.' '{print $4}')
	if [ "$last_octet" = "254" ]; then
		echo "${prefix}.253"
	else
		echo "${prefix}.254"
	fi
}

uci_set_if_diff() {
	local cfg="$1" sec="$2" opt="$3" val="$4"
	local cur
	cur=$(uci -q get "${cfg}.${sec}.${opt}")
	[ "$cur" != "$val" ] && uci set "${cfg}.${sec}.${opt}=${val}"
}

uci_add_list_unique() {
	local cfg="$1" sec="$2" opt="$3" val="$4"
	local existing old_ifs="$IFS"
	existing=$(uci -q -d '
' get "${cfg}.${sec}.${opt}" 2>/dev/null)
	IFS='
'
	for item in $existing; do
		if [ "$item" = "$val" ]; then
			IFS="$old_ifs"
			return 1
		fi
	done
	IFS="$old_ifs"
	uci add_list "${cfg}.${sec}.${opt}=${val}"
	return 0
}

delete_switch2_dhcp_hosts() {
	local sec_name="$1"
	local tag
	config_get tag "$sec_name" tag ""
	if [ "$tag" = "switch2" ]; then
		uci -q delete "dhcp.$sec_name"
	fi
}

ensure_cgi() {
	mkdir -p "$CGI_DIR"
	if [ ! -f "$CGI_FILE" ] || ! grep -q "X-Organization: Nintendo" "$CGI_FILE"; then
		cat << 'EOF' > "$CGI_FILE"
#!/bin/sh
printf "Status: 200 OK\r\n"
printf "Content-Type: text/plain\r\n"
printf "Content-Length: 2\r\n"
printf "X-Organization: Nintendo\r\n"
printf "\r\n"
printf "ok"
EOF
		chmod +x "$CGI_FILE"
	fi
}

is_empty_uci_section() {
	local sec_path="$1"
	local opts
	opts=$(uci -q show "$sec_path" 2>/dev/null | grep -v "^${sec_path}=")
	[ -z "$opts" ]
}

cleanup_lan_zone_nintendo() {
	local sec="$1"
	local zname
	config_get zname "$sec" name ""
	if [ "$zname" = "lan" ]; then
		uci -q del_list "firewall.${sec}.network=nintendo"
	fi
}

cleanup_network() {
	if uci -q get network.nintendo >/dev/null; then
		uci -q delete network.nintendo
		uci commit network
	fi

	config_load firewall
	config_foreach cleanup_lan_zone_nintendo zone
	uci -q delete firewall._switch2_zone_managed
	uci commit firewall
}

cleanup_dhcp() {
	local lan_ip="$1"
	local old_lan_ip
	old_lan_ip="$(uci -q get dhcp.main_dns._sw2_lan_ip)"
	[ -z "$old_lan_ip" ] && old_lan_ip="$lan_ip"

	uci -q delete dhcp.nintendo_dns
	uci -q delete dhcp.switch2

	config_load dhcp
	config_foreach delete_switch2_dhcp_hosts host

	if [ "$(uci -q get dhcp.main_dns._switch2_managed)" = "1" ]; then
		[ "$(uci -q get dhcp.main_dns._sw2_add_lan)" = "1" ] && [ -n "$old_lan_ip" ] && uci -q del_list dhcp.main_dns.listen_address="$old_lan_ip"
		[ "$(uci -q get dhcp.main_dns._sw2_add_lo_ip)" = "1" ] && uci -q del_list dhcp.main_dns.listen_address='127.0.0.1'
		[ "$(uci -q get dhcp.main_dns._sw2_add_lo_if)" = "1" ] && uci -q del_list dhcp.main_dns.interface='loopback'
		[ "$(uci -q get dhcp.main_dns._sw2_add_bind)" = "1" ] && uci -q delete dhcp.main_dns.bind_interfaces
		uci -q delete dhcp.main_dns._sw2_lan_ip
		uci -q delete dhcp.main_dns._sw2_add_lan
		uci -q delete dhcp.main_dns._sw2_add_lo_ip
		uci -q delete dhcp.main_dns._sw2_add_lo_if
		uci -q delete dhcp.main_dns._sw2_add_bind
		uci -q delete dhcp.main_dns._switch2_managed
	fi

	if [ "$(uci -q get dhcp.lan._switch2_managed)" = "1" ]; then
		uci -q delete dhcp.lan.instance
		uci -q delete dhcp.lan._switch2_managed
	fi

	if [ "$(uci -q get dhcp.lan._switch2_force_managed)" = "1" ]; then
		uci -q delete dhcp.lan.force
		uci -q delete dhcp.lan._switch2_force_managed
	fi

	if uci -q get dhcp.main_dns >/dev/null && is_empty_uci_section "dhcp.main_dns"; then
		uci -q delete dhcp.main_dns
	fi

	uci commit dhcp
}

cleanup_uhttpd() {
	local uhttpd_sec
	uhttpd_sec=$(get_main_uhttpd_sec)
	uci -q delete uhttpd.nintendo_ctest
	if [ "$(uci -q get uhttpd.${uhttpd_sec}._switch2_managed)" = "1" ]; then
		local orig_list orig_redir old_ifs="$IFS"
		orig_list=$(uci -q -d '
' get uhttpd.${uhttpd_sec}._sw2_orig_listen 2>/dev/null)
		orig_redir=$(uci -q get uhttpd.${uhttpd_sec}._sw2_orig_redir)
		uci -q delete uhttpd.${uhttpd_sec}.listen_http
		if [ -n "$orig_list" ]; then
			IFS='
'
			for item in $orig_list; do
				[ -n "$item" ] && uci add_list uhttpd.${uhttpd_sec}.listen_http="$item"
			done
			IFS="$old_ifs"
		else
			uci add_list uhttpd.${uhttpd_sec}.listen_http='0.0.0.0:80'
			uci add_list uhttpd.${uhttpd_sec}.listen_http='[::]:80'
		fi
		if [ -n "$orig_redir" ]; then
			uci set uhttpd.${uhttpd_sec}.redirect_https="$orig_redir"
		fi
		uci -q delete uhttpd.${uhttpd_sec}._sw2_orig_listen
		uci -q delete uhttpd.${uhttpd_sec}._sw2_orig_redir
		uci -q delete uhttpd.${uhttpd_sec}._switch2_managed
	fi
	uci commit uhttpd
	rm -rf /www_nintendo
}

cleanup_firewall() {
	if [ -f "$FW_USER" ]; then
		if grep -q "^# BEGIN SWITCH2-BLOCK$" "$FW_USER" && grep -q "^# END SWITCH2-BLOCK$" "$FW_USER"; then
			sed -i '/^# BEGIN SWITCH2-BLOCK$/,/^# END SWITCH2-BLOCK$/d' "$FW_USER"
		fi
		sed -i '/Block_Switch2_IPv6_Input/d' "$FW_USER"
		sed -i '/Block_Switch2_IPv6_Forward/d' "$FW_USER"
		sed -i '/Block_Switch2_All_Forward/d' "$FW_USER"
	fi

	if uci -q get firewall.switch2_fw_user >/dev/null; then
		uci -q delete firewall.switch2_fw_user
		uci commit firewall
	fi

	rm -f "$NFT_D_FILE"

	if is_fw4; then
		for chain in input forward; do
			local handles
			handles=$(nft -a list chain inet fw4 $chain 2>/dev/null | grep -E "Block_Switch2_(IPv6_Input|IPv6_Forward|All_Forward)" | awk '{print $NF}')
			for h in $handles; do
				nft delete rule inet fw4 $chain handle "$h" 2>/dev/null
			done
		done
		nft delete chain inet fw4 switch2_block_input 2>/dev/null
		nft delete chain inet fw4 switch2_block_ipv6_forward 2>/dev/null
		nft delete chain inet fw4 switch2_block_forward 2>/dev/null
	else
		if command -v ip6tables >/dev/null 2>&1; then
			ip6tables -S INPUT 2>/dev/null | grep "Block_Switch2_IPv6_Input" | sed 's/^-A /-D /' | while read -r rule; do
				ip6tables $rule 2>/dev/null
			done
			ip6tables -S FORWARD 2>/dev/null | grep -E "Block_Switch2_(IPv6_Forward|All_Forward)" | sed 's/^-A /-D /' | while read -r rule; do
				ip6tables $rule 2>/dev/null
			done
		fi
		if command -v iptables >/dev/null 2>&1; then
			iptables -S FORWARD 2>/dev/null | grep "Block_Switch2_All_Forward" | sed 's/^-A /-D /' | while read -r rule; do
				iptables $rule 2>/dev/null
			done
		fi
	fi
}

apply_network() {
	local spoof_ip="$1"
	local plen
	plen=$(detect_lan_prefix_len)

	if [ "$(uci -q get network.nintendo)" != "interface" ]; then
		uci set network.nintendo='interface'
	fi
	uci_set_if_diff network nintendo proto 'static'
	uci_set_if_diff network nintendo device 'br-lan'
	if [ "$(uci -q get network.nintendo.ipaddr)" != "${spoof_ip}/${plen}" ]; then
		uci -q delete network.nintendo.ipaddr
		uci add_list network.nintendo.ipaddr="${spoof_ip}/${plen}"
	fi
	uci commit network

	local i=0
	while uci -q get firewall.@zone[$i] >/dev/null; do
		if [ "$(uci -q get firewall.@zone[$i].name)" = "lan" ]; then
			uci_add_list_unique firewall "@zone[$i]" network 'nintendo'
		fi
		i=$((i + 1))
	done
	uci_set_if_diff firewall _switch2_zone_managed '1'
	uci commit firewall
}

apply_dhcp() {
	local lan_ip="$1"
	local spoof_ip="$2"
	local force_dhcp="$3"
	local work_mode="$4"

	if ! uci -q get dhcp.main_dns >/dev/null; then
		if uci -q get dhcp.@dnsmasq[0] >/dev/null; then
			uci rename dhcp.@dnsmasq[0]='main_dns'
		else
			uci set dhcp.main_dns='dnsmasq'
		fi
	fi

	local prev_lan_ip
	prev_lan_ip="$(uci -q get dhcp.main_dns._sw2_lan_ip)"
	if [ -n "$prev_lan_ip" ] && [ "$prev_lan_ip" != "$lan_ip" ] && [ "$(uci -q get dhcp.main_dns._sw2_add_lan)" = "1" ]; then
		uci -q del_list dhcp.main_dns.listen_address="$prev_lan_ip"
		uci -q delete dhcp.main_dns._sw2_add_lan
	fi

	uci_set_if_diff dhcp main_dns _switch2_managed '1'
	uci_set_if_diff dhcp main_dns _sw2_lan_ip "$lan_ip"

	if uci_add_list_unique dhcp main_dns listen_address "$lan_ip"; then
		uci set dhcp.main_dns._sw2_add_lan='1'
	fi
	if uci_add_list_unique dhcp main_dns listen_address '127.0.0.1'; then
		uci set dhcp.main_dns._sw2_add_lo_ip='1'
	fi
	if uci_add_list_unique dhcp main_dns interface 'loopback'; then
		uci set dhcp.main_dns._sw2_add_lo_if='1'
	fi
	if [ "$(uci -q get dhcp.main_dns.bind_interfaces)" != "1" ]; then
		uci set dhcp.main_dns.bind_interfaces='1'
		uci set dhcp.main_dns._sw2_add_bind='1'
	fi

	if [ -z "$(uci -q get dhcp.lan.instance)" ]; then
		uci set dhcp.lan.instance='main_dns'
		uci set dhcp.lan._switch2_managed='1'
	fi

	if [ "$force_dhcp" = "1" ]; then
		if [ "$(uci -q get dhcp.lan.force)" != "1" ]; then
			uci set dhcp.lan.force='1'
			uci set dhcp.lan._switch2_force_managed='1'
		fi
	else
		if [ "$(uci -q get dhcp.lan._switch2_force_managed)" = "1" ]; then
			uci -q delete dhcp.lan.force
			uci -q delete dhcp.lan._switch2_force_managed
		fi
	fi

	if [ "$(uci -q get dhcp.nintendo_dns)" != "dnsmasq" ]; then
		uci set dhcp.nintendo_dns='dnsmasq'
	fi
	uci_add_list_unique dhcp nintendo_dns notinterface 'lan'
	if [ "$(uci -q get dhcp.nintendo_dns.listen_address)" != "$spoof_ip" ]; then
		uci -q delete dhcp.nintendo_dns.listen_address
		uci add_list dhcp.nintendo_dns.listen_address="$spoof_ip"
	fi
	uci_set_if_diff dhcp nintendo_dns bind_interfaces '1'
	uci_set_if_diff dhcp nintendo_dns port '53'
	uci_set_if_diff dhcp nintendo_dns noresolv '1'
	uci_set_if_diff dhcp nintendo_dns localuse '0'
	uci_set_if_diff dhcp nintendo_dns rebind_protection '0'
	uci_set_if_diff dhcp nintendo_dns filter_aaaa '1'

	uci -q delete dhcp.nintendo_dns.address
	uci -q delete dhcp.nintendo_dns.server

	TMP_SPOOF_DOMAINS="/tmp/switch2-block.spoof.domains"
	TMP_BLOCK_DOMAINS="/tmp/switch2-block.block.domains"
	: > "$TMP_SPOOF_DOMAINS"
	: > "$TMP_BLOCK_DOMAINS"

	collect_spoof_domain() {
		local d
		d=$(echo "$1" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
		[ -z "$d" ] && return
		grep -Fxq "$d" "$TMP_SPOOF_DOMAINS" || echo "$d" >> "$TMP_SPOOF_DOMAINS"
	}

	collect_block_domain() {
		local d
		d=$(echo "$1" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
		[ -z "$d" ] && return
		grep -Fxq "$d" "$TMP_SPOOF_DOMAINS" && return
		grep -Fxq "$d" "$TMP_BLOCK_DOMAINS" || echo "$d" >> "$TMP_BLOCK_DOMAINS"
	}

	config_load "$CONF"
	config_list_foreach global spoof_domain collect_spoof_domain
	if [ ! -s "$TMP_SPOOF_DOMAINS" ]; then
		echo "ctest.p01.ctest.srv.nintendo.net" >> "$TMP_SPOOF_DOMAINS"
	fi

	while read -r d; do
		[ -n "$d" ] && uci add_list dhcp.nintendo_dns.address="/${d}/${spoof_ip}"
	done < "$TMP_SPOOF_DOMAINS"

	if [ "$work_mode" = "dns_redirect" ]; then
		local redirect_dns
		config_load "$CONF"
		config_get redirect_dns global redirect_dns ""
		[ -z "$redirect_dns" ] && redirect_dns="$lan_ip"
		config_list_foreach global block_domain collect_block_domain
		while read -r d; do
			[ -n "$d" ] && uci add_list dhcp.nintendo_dns.address="/${d}/127.0.0.1"
		done < "$TMP_BLOCK_DOMAINS"
		uci_set_if_diff dhcp nintendo_dns noresolv '1'
		if [ -n "$redirect_dns" ]; then
			uci_add_list_unique dhcp nintendo_dns server "$redirect_dns"
		else
			uci_set_if_diff dhcp nintendo_dns noresolv '0'
		fi
	else
		uci_set_if_diff dhcp nintendo_dns noresolv '1'
		uci_add_list_unique dhcp nintendo_dns server '//'
	fi

	rm -f "$TMP_SPOOF_DOMAINS" "$TMP_BLOCK_DOMAINS"

	uci_set_if_diff dhcp nintendo_dns leasefile '/tmp/dhcp.leases.nintendo'

	if [ "$(uci -q get dhcp.switch2)" != "tag" ]; then
		uci set dhcp.switch2='tag'
	fi
	if [ "$(uci -q get dhcp.switch2.dhcp_option)" != "6,${spoof_ip}" ]; then
		uci -q delete dhcp.switch2.dhcp_option
		uci add_list dhcp.switch2.dhcp_option="6,${spoof_ip}"
	fi

	config_load dhcp
	config_foreach delete_switch2_dhcp_hosts host

	add_host_entry() {
		local cfg="$1"
		local name mac ip
		config_get name "$cfg" name "Switch2"
		config_get mac "$cfg" mac ""
		config_get ip "$cfg" ip ""
		mac=$(echo "$mac" | tr 'a-f' 'A-F' | tr -d ' ')
		[ -z "$mac" ] && return
		local hsec
		hsec=$(uci add dhcp host)
		uci set dhcp.$hsec.name="$name"
		uci set dhcp.$hsec.dns='1'
		uci set dhcp.$hsec.mac="$mac"
		[ -n "$ip" ] && uci set dhcp.$hsec.ip="$ip"
		uci set dhcp.$hsec.tag='switch2'
	}
	config_load "$CONF"
	config_foreach add_host_entry device
	uci commit dhcp
}

apply_uhttpd() {
	local lan_ip="$1"
	local spoof_ip="$2"
	local uhttpd_sec
	uhttpd_sec=$(get_main_uhttpd_sec)
	ensure_cgi

	if [ "$(uci -q get uhttpd.${uhttpd_sec}._switch2_managed)" != "1" ]; then
		local cur_listen cur_redir old_ifs="$IFS"
		cur_listen=$(uci -q -d '
' get uhttpd.${uhttpd_sec}.listen_http 2>/dev/null)
		if [ -n "$cur_listen" ]; then
			uci -q delete uhttpd.${uhttpd_sec}._sw2_orig_listen
			IFS='
'
			for item in $cur_listen; do
				[ -n "$item" ] && uci add_list uhttpd.${uhttpd_sec}._sw2_orig_listen="$item"
			done
			IFS="$old_ifs"
		fi
		cur_redir=$(uci -q get uhttpd.${uhttpd_sec}.redirect_https)
		[ -n "$cur_redir" ] && uci set uhttpd.${uhttpd_sec}._sw2_orig_redir="$cur_redir"
		uci set uhttpd.${uhttpd_sec}._switch2_managed='1'
	fi

	uci -q delete uhttpd.${uhttpd_sec}.listen_http
	uci_add_list_unique uhttpd "$uhttpd_sec" listen_http "${lan_ip}:80"
	uci_add_list_unique uhttpd "$uhttpd_sec" listen_http "127.0.0.1:80"
	uci_set_if_diff uhttpd "$uhttpd_sec" redirect_https '0'

	if [ "$(uci -q get uhttpd.nintendo_ctest)" != "uhttpd" ]; then
		uci set uhttpd.nintendo_ctest='uhttpd'
	fi
	if [ "$(uci -q get uhttpd.nintendo_ctest.listen_http)" != "${spoof_ip}:80" ]; then
		uci -q delete uhttpd.nintendo_ctest.listen_http
		uci add_list uhttpd.nintendo_ctest.listen_http="${spoof_ip}:80"
	fi
	uci_set_if_diff uhttpd nintendo_ctest home '/www_nintendo'
	uci_set_if_diff uhttpd nintendo_ctest cgi_prefix '/cgi-bin'
	uci_add_list_unique uhttpd nintendo_ctest index_page 'cgi-bin/ctest'
	uci_set_if_diff uhttpd nintendo_ctest error_page '/cgi-bin/ctest'
	uci_set_if_diff uhttpd nintendo_ctest rfc1918_filter '0'
	uci_set_if_diff uhttpd nintendo_ctest no_dirlists '1'
	uci_set_if_diff uhttpd nintendo_ctest max_requests '8'
	uci_set_if_diff uhttpd nintendo_ctest max_connections '32'
	uci_set_if_diff uhttpd nintendo_ctest script_timeout '10'
	uci_set_if_diff uhttpd nintendo_ctest network_timeout '10'
	uci commit uhttpd
}

ensure_fw_user_include() {
	local is_fw4_flag="$1"
	local has_user_inc=0
	local i=0
	while uci -q get firewall.@include[$i] >/dev/null; do
		if [ "$(uci -q get firewall.@include[$i].path)" = "$FW_USER" ]; then
			has_user_inc=1
			uci_set_if_diff firewall "@include[$i]" enabled '1'
			[ "$is_fw4_flag" = "1" ] && uci_set_if_diff firewall "@include[$i]" fw4_compatible '1'
			break
		fi
		i=$((i + 1))
	done
	if [ "$has_user_inc" -eq 0 ]; then
		uci set firewall.switch2_fw_user='include'
		uci set firewall.switch2_fw_user.type='script'
		uci set firewall.switch2_fw_user.path="$FW_USER"
		[ "$is_fw4_flag" = "1" ] && uci set firewall.switch2_fw_user.fw4_compatible='1'
		uci set firewall.switch2_fw_user.enabled='1'
	fi
	uci commit firewall
}

apply_firewall() {
	local fw_mode="$1"
	local work_mode="$2"
	local global_block_wan ipv6_only_mode=0
	cleanup_firewall

	if [ "$work_mode" = "dns_redirect" ]; then
		ipv6_only_mode=1
		log_msg "Work mode is dns_redirect; applying IPv6-only block rules for configured device MACs"
	else
		config_load "$CONF"
		config_get global_block_wan global block_wan "1"
		if [ "$global_block_wan" != "1" ]; then
			log_msg "Global block_wan is disabled; skipping firewall WAN blocking rules"
			return 0
		fi
	fi

	TMP_MACS="/tmp/switch2-block.macs"
	: > "$TMP_MACS"

	collect_macs() {
		local cfg="$1"
		local mac
		config_get mac "$cfg" mac ""
		mac=$(echo "$mac" | tr 'a-f' 'A-F' | tr -d ' ')
		[ -z "$mac" ] && return
		grep -qi "^${mac}$" "$TMP_MACS" || echo "$mac" >> "$TMP_MACS"
	}
	config_load "$CONF"
	config_foreach collect_macs device

	if [ ! -s "$TMP_MACS" ]; then
		rm -f "$TMP_MACS"
		return 0
	fi

	if is_fw4; then
		if [ "$fw_mode" = "nftables_d" ]; then
			log_msg "Using fw4 + native /etc/nftables.d/ mode (ipv6_only=$ipv6_only_mode)"
			mkdir -p /etc/nftables.d
			if [ "$ipv6_only_mode" -eq 1 ]; then
				{
					echo "chain switch2_block_ipv6_forward {"
					echo "	type filter hook forward priority filter - 5; policy accept;"
					while read -r mac; do
						echo "	ether saddr $mac meta nfproto ipv6 counter drop comment \"Block_Switch2_IPv6_Forward\""
					done < "$TMP_MACS"
					echo "}"
				} > "$NFT_D_FILE"
			else
				{
					echo "chain switch2_block_input {"
					echo "	type filter hook input priority filter - 5; policy accept;"
					while read -r mac; do
						echo "	ether saddr $mac ip6 nexthdr icmpv6 counter drop comment \"Block_Switch2_IPv6_Input\""
					done < "$TMP_MACS"
					echo "}"
					echo ""
					echo "chain switch2_block_forward {"
					echo "	type filter hook forward priority filter - 5; policy accept;"
					while read -r mac; do
						echo "	ether saddr $mac counter drop comment \"Block_Switch2_All_Forward\""
					done < "$TMP_MACS"
					echo "}"
				} > "$NFT_D_FILE"
			fi
		else
			log_msg "Using fw4 + /etc/firewall.user mode (ipv6_only=$ipv6_only_mode)"
			ensure_fw_user_include "1"
			[ ! -f "$FW_USER" ] && touch "$FW_USER"
			{
				echo "# BEGIN SWITCH2-BLOCK"
				while read -r mac; do
					if [ "$ipv6_only_mode" -eq 1 ]; then
						echo "nft insert rule inet fw4 forward ether saddr $mac meta nfproto ipv6 counter drop comment \"Block_Switch2_IPv6_Forward\""
					else
						echo "nft insert rule inet fw4 input ether saddr $mac ip6 nexthdr icmpv6 counter drop comment \"Block_Switch2_IPv6_Input\""
						echo "nft insert rule inet fw4 forward ether saddr $mac counter drop comment \"Block_Switch2_All_Forward\""
					fi
				done < "$TMP_MACS"
				echo "# END SWITCH2-BLOCK"
			} >> "$FW_USER"
		fi
	else
		log_msg "Using fw3 (iptables/ip6tables) + /etc/firewall.user mode (ipv6_only=$ipv6_only_mode)"
		ensure_fw_user_include "0"
		[ ! -f "$FW_USER" ] && touch "$FW_USER"
		{
			echo "# BEGIN SWITCH2-BLOCK"
			while read -r mac; do
				if [ "$ipv6_only_mode" -eq 1 ]; then
					echo "command -v ip6tables >/dev/null 2>&1 && ip6tables -I FORWARD -m mac --mac-source $mac -m comment --comment \"Block_Switch2_IPv6_Forward\" -j DROP"
				else
					echo "command -v ip6tables >/dev/null 2>&1 && ip6tables -I INPUT -m mac --mac-source $mac -p ipv6-icmp -m comment --comment \"Block_Switch2_IPv6_Input\" -j DROP"
					echo "command -v ip6tables >/dev/null 2>&1 && ip6tables -I FORWARD -m mac --mac-source $mac -m comment --comment \"Block_Switch2_All_Forward\" -j DROP"
					echo "command -v iptables >/dev/null 2>&1 && iptables -I FORWARD -m mac --mac-source $mac -m comment --comment \"Block_Switch2_All_Forward\" -j DROP"
				fi
			done < "$TMP_MACS"
			echo "# END SWITCH2-BLOCK"
		} >> "$FW_USER"
	fi
	rm -f "$TMP_MACS"
}

inject_nft_fallback() {
	if is_fw4 && [ "$1" = "nftables_d" ] && [ -s "$NFT_D_FILE" ]; then
		if ! nft list table inet fw4 2>/dev/null | grep -qE "switch2_block_(forward|ipv6_forward)"; then
			log_msg "fw4 did not auto-include $NFT_D_FILE, injecting manually into inet fw4"
			nft delete chain inet fw4 switch2_block_input 2>/dev/null
			nft delete chain inet fw4 switch2_block_ipv6_forward 2>/dev/null
			nft delete chain inet fw4 switch2_block_forward 2>/dev/null
			{
				echo "table inet fw4 {"
				cat "$NFT_D_FILE"
				echo "}"
			} | nft -f - 2>/dev/null
		fi
	fi
}

reload_proxy_fw() {
	[ -x /usr/share/shadowsocksr/firewall.include ] && /usr/share/shadowsocksr/firewall.include >/dev/null 2>&1
	[ -x /usr/share/passwall/firewall.include ] && /usr/share/passwall/firewall.include >/dev/null 2>&1
	[ -x /usr/share/passwall2/firewall.include ] && /usr/share/passwall2/firewall.include >/dev/null 2>&1
}

warmup_dns_redirect() {
	local target_ip probe_domain i rc
	target_ip=$(uci -q get "${CONF}.global.spoof_ip")
	[ -z "$target_ip" ] && return 0

	probe_domain=""
	_pick_first_spoof_domain() {
		local d
		[ -n "$probe_domain" ] && return
		d=$(echo "$1" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
		[ -n "$d" ] && probe_domain="$d"
	}
	config_load "$CONF"
	config_list_foreach global spoof_domain _pick_first_spoof_domain
	[ -z "$probe_domain" ] && return 0

	(
		sleep 10
		i=1
		while [ "$i" -le 5 ]; do
			if nslookup "$probe_domain" "$target_ip" 2>/dev/null | grep -qE "Address[^:]*:[[:space:]]*[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+"; then
				if [ -x /usr/libexec/switch2-block/test_redirect.sh ]; then
					/usr/libexec/switch2-block/test_redirect.sh "$target_ip" spoof "$probe_domain" >/dev/null 2>&1
					rc=$?
					[ "$rc" -eq 0 ] && break
				else
					break
				fi
			fi
			sleep 2
			i=$((i + 1))
		done
	) >/dev/null 2>&1 &
}

start_service() {
	config_load "$CONF"
	local enabled lan_ip spoof_ip force_dhcp fw_mode work_mode
	config_get_bool enabled global enabled 0
	config_get work_mode global work_mode "block_spoof"
	config_get_bool force_dhcp global force_dhcp 0
	config_get fw_mode global fw_mode "firewall_user"
	config_get lan_ip global lan_ip ""
	config_get spoof_ip global spoof_ip ""

	if [ "$work_mode" != "dns_redirect" ]; then
		work_mode="block_spoof"
	fi

	if [ "$enabled" -eq 0 ]; then
		stop_service
		return 0
	fi

	if [ -z "$lan_ip" ]; then
		lan_ip=$(detect_lan_ip)
		[ -n "$lan_ip" ] && uci_set_if_diff "$CONF" global lan_ip "$lan_ip"
	fi
	if [ -z "$spoof_ip" ] && [ -n "$lan_ip" ]; then
		spoof_ip=$(derive_spoof_ip "$lan_ip")
		[ -n "$spoof_ip" ] && uci_set_if_diff "$CONF" global spoof_ip "$spoof_ip"
	fi
	uci commit "$CONF"

	if [ -z "$lan_ip" ] || [ -z "$spoof_ip" ] || [ "$lan_ip" = "$spoof_ip" ]; then
		log_msg "Error: Invalid or undetected LAN/Spoof IP (LAN: '$lan_ip', Spoof: '$spoof_ip'), aborting."
		return 1
	fi

	log_msg "Applying Switch 2 spoof & block (Mode: $work_mode, LAN: $lan_ip, Spoof: $spoof_ip, ForceDHCP: $force_dhcp, FWMode: $fw_mode)"
	apply_network "$spoof_ip"
	apply_dhcp "$lan_ip" "$spoof_ip" "$force_dhcp" "$work_mode"
	apply_uhttpd "$lan_ip" "$spoof_ip"
	apply_firewall "$fw_mode" "$work_mode"

	if ! ifstatus nintendo 2>/dev/null | grep -q '"up": true'; then
		ifup nintendo >/dev/null 2>&1
	fi
	sleep 1
	/etc/init.d/dnsmasq restart
	/etc/init.d/uhttpd restart
	/etc/init.d/firewall restart

	inject_nft_fallback "$fw_mode"
	reload_proxy_fw

	if [ "$work_mode" = "dns_redirect" ]; then
		warmup_dns_redirect
	fi
}

stop_service() {
	config_load "$CONF"
	local lan_ip
	config_get lan_ip global lan_ip ""
	[ -z "$lan_ip" ] && lan_ip=$(detect_lan_ip)

	log_msg "Disabling Switch 2 spoof & restoring default OpenWrt services"
	cleanup_firewall
	cleanup_uhttpd
	cleanup_dhcp "$lan_ip"
	ifdown nintendo >/dev/null 2>&1
	cleanup_network

	/etc/init.d/dnsmasq restart
	/etc/init.d/uhttpd restart
	/etc/init.d/firewall restart
	reload_proxy_fw
}

reload_nft_only() {
	config_load "$CONF"
	local enabled fw_mode work_mode
	config_get_bool enabled global enabled 0
	config_get work_mode global work_mode "block_spoof"
	config_get fw_mode global fw_mode "firewall_user"
	if [ "$work_mode" != "dns_redirect" ]; then
		work_mode="block_spoof"
	fi
	if [ "$enabled" -eq 1 ]; then
		apply_firewall "$fw_mode" "$work_mode"
		/etc/init.d/firewall restart
		inject_nft_fallback "$fw_mode"
		reload_proxy_fw
	fi
}

case "$1" in
	start|restart)
		start_service
		;;
	stop)
		stop_service
		;;
	nft_only)
		reload_nft_only
		;;
	*)
		echo "Usage: $0 {start|stop|restart|nft_only}"
		exit 1
		;;
esac
