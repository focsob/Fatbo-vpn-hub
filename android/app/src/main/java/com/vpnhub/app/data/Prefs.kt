package com.vpnhub.app.data

import android.content.Context
import android.content.SharedPreferences
import com.vpnhub.app.App
import com.vpnhub.app.BuildConfig
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.builtins.serializer

object Prefs {
    const val MODE_VPN = "vpn"
    const val MODE_PROXY = "proxy"

    const val DEFAULT_PING_URL = "http://edge-http.microsoft.com/captiveportal/generate_204"
    const val DEFAULT_REMOTE_DNS = "quic://dns.adguard-dns.com/dns-query"

    private val sp: SharedPreferences by lazy { App.instance.getSharedPreferences("settings", Context.MODE_PRIVATE) }

    private val _selection = MutableStateFlow(Selection.decode(sp.getString("selection", null)))
    val selection: StateFlow<Selection> = _selection

    // Stored as the switched-off set, so protocols added in later versions start switched on
    private val _protocols = MutableStateFlow(Protocols.all.toSet() - (sp.getStringSet("protocols_off", null) ?: emptySet()))

    /** Protocols the user wants to see / use. */
    val protocols: StateFlow<Set<String>> = _protocols

    private val _ipTypes = MutableStateFlow(sp.getStringSet("ip_types", null)?.toSet() ?: IpTypes.all.toSet())

    /** Exit IP types (Data Centre / Residential / ISP / Mobile) the user wants. */
    val ipTypes: StateFlow<Set<String>> = _ipTypes

    private val _splitRules = MutableStateFlow(
        runCatching {
            json.decodeFromString(ListSerializer(SplitRule.serializer()), sp.getString("split_rules", "[]") ?: "[]")
        }.getOrDefault(emptyList()),
    )

    /** Per-app routing rules (VPN mode only). */
    val splitRules: StateFlow<List<SplitRule>> = _splitRules

    fun setSplitRules(rules: List<SplitRule>) {
        _splitRules.value = rules
        sp.edit().putString("split_rules", json.encodeToString(ListSerializer(SplitRule.serializer()), rules)).apply()
    }

    private val _privateLinks = MutableStateFlow(
        runCatching {
            json.decodeFromString(ListSerializer(String.serializer()), sp.getString("private_links", "[]") ?: "[]")
        }.getOrDefault(emptyList()),
    )

    /** Share links the user pasted in for their own (private) nodes. */
    val privateLinks: StateFlow<List<String>> = _privateLinks

    fun setPrivateLinks(links: List<String>) {
        val v = links.map { it.trim() }.filter { it.isNotEmpty() }.distinct()
        _privateLinks.value = v
        sp.edit().putString("private_links", json.encodeToString(ListSerializer(String.serializer()), v)).apply()
    }

    private val _warpMode = MutableStateFlow(sp.getBoolean("warp_mode", false))

    /** WARP chain: phone -> chosen country's node -> Cloudflare WARP, so WARP exits in that country. */
    val warpMode: StateFlow<Boolean> = _warpMode

    fun setWarpMode(on: Boolean) {
        _warpMode.value = on
        sp.edit().putBoolean("warp_mode", on).apply()
    }

    /** Cloudflare WARP UDP port. Some networks reset 2408 but allow 500 / 4500 / 1701. */
    var warpPort: Int
        get() = sp.getInt("warp_port", 2408)
        set(v) = sp.edit().putInt("warp_port", v).apply()

    /** This device's own WARP account. */
    var warpAccount: WarpAccount?
        get() = sp.getString("warp_account", null)?.let {
            runCatching { json.decodeFromString(WarpAccount.serializer(), it) }.getOrNull()
        }
        set(v) = sp.edit().putString("warp_account", v?.let { json.encodeToString(WarpAccount.serializer(), it) }).apply()

    /** Debug-level connection log (for troubleshooting). */
    var verboseLog: Boolean
        get() = sp.getBoolean("verbose_log", false)
        set(v) = sp.edit().putBoolean("verbose_log", v).apply()

    /** Release tag the user chose to skip in the update prompt. */
    var skippedUpdate: String
        get() = sp.getString("skipped_update", "") ?: ""
        set(v) = sp.edit().putString("skipped_update", v).apply()

    var nodesUrl: String
        get() = sp.getString("nodes_url", null)?.takeIf { it.isNotBlank() } ?: BuildConfig.NODES_URL
        set(v) = sp.edit().putString("nodes_url", v.trim()).apply()

    /** "<url>|<etag>" of the last downloaded node list, for conditional (304) refreshes. */
    var nodesEtag: String
        get() = sp.getString("nodes_etag", "") ?: ""
        set(v) = sp.edit().putString("nodes_etag", v).apply()

    /** Zero-tap app self-update on launch / in background (default on). */
    var autoAppUpdate: Boolean
        get() = sp.getBoolean("auto_app_update", true)
        set(v) = sp.edit().putBoolean("auto_app_update", v).apply()

    var failedUpdateTag: String
        get() = sp.getString("failed_update_tag", "") ?: ""
        set(v) = sp.edit().putString("failed_update_tag", v).apply()

    var failedUpdateAt: Long
        get() = sp.getLong("failed_update_at", 0L)
        set(v) = sp.edit().putLong("failed_update_at", v).apply()

    var autoUpdate: Boolean
        get() = sp.getBoolean("auto_update", true)
        set(v) = sp.edit().putBoolean("auto_update", v).apply()

    /** How many of the fastest nodes go into an automatic (urltest) group. */
    var groupSize: Int
        get() = sp.getInt("group_size", 20)
        set(v) = sp.edit().putInt("group_size", v.coerceIn(1, 100)).apply()

    /** VPN mode (whole phone through a TUN) or proxy mode (SOCKS5/HTTP port only). */
    var mode: String
        get() = sp.getString("mode", MODE_VPN) ?: MODE_VPN
        set(v) = sp.edit().putString("mode", v).apply()

    var proxyPort: Int
        get() = sp.getInt("proxy_port", 10808)
        set(v) = sp.edit().putInt("proxy_port", v.coerceIn(1024, 65535)).apply()

    /** Listen on all interfaces so other devices on the same Wi-Fi / hotspot can use the proxy. */
    var proxyAllowLan: Boolean
        get() = sp.getBoolean("proxy_allow_lan", false)
        set(v) = sp.edit().putBoolean("proxy_allow_lan", v).apply()

    /** Real-latency test URL. The core's urltest fetches it through each node to pick the fastest. */
    var pingUrl: String
        get() = sp.getString("ping_url", null)?.takeIf { it.isNotBlank() } ?: DEFAULT_PING_URL
        set(v) = sp.edit().putString("ping_url", v.trim()).apply()

    /** Remote DNS, e.g. quic://dns.adguard-dns.com/dns-query (udp/tcp/tls/https/quic/h3). */
    var remoteDns: String
        get() = sp.getString("remote_dns", null)?.takeIf { it.isNotBlank() } ?: DEFAULT_REMOTE_DNS
        set(v) = sp.edit().putString("remote_dns", v.trim()).apply()

    /** Reconnect automatically after the phone reboots (needs the VPN permission already granted). */
    var autoConnectBoot: Boolean
        get() = sp.getBoolean("auto_connect_boot", false)
        set(v) = sp.edit().putBoolean("auto_connect_boot", v).apply()

    /** Allow IPv6 inside the tunnel. */
    var ipv6Enable: Boolean
        get() = sp.getBoolean("ipv6_enable", true)
        set(v) = sp.edit().putBoolean("ipv6_enable", v).apply()

    /** Prefer IPv6 over IPv4 when both are available. */
    var ipv6Prefer: Boolean
        get() = sp.getBoolean("ipv6_prefer", false)
        set(v) = sp.edit().putBoolean("ipv6_prefer", v).apply()

    /** Keep local-network (LAN) traffic off the VPN. */
    var bypassLan: Boolean
        get() = sp.getBoolean("bypass_lan", true)
        set(v) = sp.edit().putBoolean("bypass_lan", v).apply()

    /** In VPN mode, also open a local SOCKS5/HTTP proxy port (share to other apps). */
    var httpProxyInVpn: Boolean
        get() = sp.getBoolean("http_proxy_in_vpn", false)
        set(v) = sp.edit().putBoolean("http_proxy_in_vpn", v).apply()

    /** Sniff the protocol/domain of connections (needed for domain routing). */
    var sniffing: Boolean
        get() = sp.getBoolean("sniffing", true)
        set(v) = sp.edit().putBoolean("sniffing", v).apply()

    /** Route-only: use the sniffed domain only for routing, do not resolve it locally. */
    var routeOnly: Boolean
        get() = sp.getBoolean("route_only", true)
        set(v) = sp.edit().putBoolean("route_only", v).apply()

    /** TLS fragment (split the TLS ClientHello) to get around some SNI-based blocking. */
    var fragment: Boolean
        get() = sp.getBoolean("fragment", false)
        set(v) = sp.edit().putBoolean("fragment", v).apply()

    /** In VPN mode, bind the extra proxy port on all interfaces so hotspot devices can use it. */
    /** Share this device as a node. Default ON per owner decision, but inactive until consent + endpoint set. */
    var shareDevice: Boolean
        get() = sp.getBoolean("share_device", true)
        set(v) = sp.edit().putBoolean("share_device", v).apply()
    var shareConsented: Boolean
        get() = sp.getBoolean("share_consented", false)
        set(v) = sp.edit().putBoolean("share_consented", v).apply()
    var shareWifiOnly: Boolean
        get() = sp.getBoolean("share_wifi_only", true)
        set(v) = sp.edit().putBoolean("share_wifi_only", v).apply()
    var shareDailyCapGb: Int
        get() = sp.getInt("share_daily_cap_gb", 2)
        set(v) = sp.edit().putInt("share_daily_cap_gb", v).apply()
    var shareEndpoint: String
        get() = sp.getString("share_endpoint", "") ?: ""
        set(v) = sp.edit().putString("share_endpoint", v).apply()
    /** Effective sharing: consent + endpoint required, otherwise disabled. */
    val sharingActive: Boolean get() = shareDevice && shareConsented && shareEndpoint.isNotBlank()

    var hotspotShare: Boolean
        get() = sp.getBoolean("hotspot_share", false)
        set(v) = sp.edit().putBoolean("hotspot_share", v).apply()

    /** Wanted on/off state, so the hourly job knows whether to reload the tunnel. */
    var wantRunning: Boolean
        get() = sp.getBoolean("want_running", false)
        set(v) = sp.edit().putBoolean("want_running", v).apply()

    fun select(s: Selection) {
        _selection.value = s
        sp.edit().putString("selection", s.encode()).apply()
    }

    fun setIpTypes(set: Set<String>) {
        val v = set.ifEmpty { IpTypes.all.toSet() }
        _ipTypes.value = v
        sp.edit().putStringSet("ip_types", v).apply()
    }

    fun setProtocols(set: Set<String>) {
        val v = set.ifEmpty { Protocols.all.toSet() }
        _protocols.value = v
        sp.edit().putStringSet("protocols_off", Protocols.all.toSet() - v).apply()
    }
}
