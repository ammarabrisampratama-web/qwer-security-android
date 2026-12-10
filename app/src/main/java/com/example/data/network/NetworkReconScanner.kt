package com.example.data.network

import com.example.domain.model.CtSubdomainItem
import com.example.domain.model.CtSubdomainResult
import com.example.domain.model.DnsReconResult
import com.example.domain.model.DnsRecordItem
import com.example.domain.model.EmailSecurityAudit
import com.example.domain.model.PortScanResult
import com.example.domain.model.RdapDomainInfo
import com.example.domain.model.Severity
import com.squareup.moshi.JsonClass
import com.squareup.moshi.Moshi
import com.squareup.moshi.kotlin.reflect.KotlinJsonAdapterFactory
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.Socket
import java.util.Locale
import java.util.concurrent.TimeUnit

@JsonClass(generateAdapter = false)
data class DohResponse(
    val Status: Int = 0,
    val Answer: List<DohAnswer>? = null
)

@JsonClass(generateAdapter = false)
data class DohAnswer(
    val name: String = "",
    val type: Int = 0,
    val TTL: Int = 0,
    val data: String = ""
)

class NetworkReconScanner {

    private val client = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(14, TimeUnit.SECONDS)
        .build()

    private val moshi = Moshi.Builder()
        .addLast(KotlinJsonAdapterFactory())
        .build()

    private val dohAdapter = moshi.adapter(DohResponse::class.java)

    suspend fun resolveDnsAndAudit(
        rawDomain: String,
        onTelemetry: (String) -> Unit = {}
    ): Result<DnsReconResult> = withContext(Dispatchers.IO) {
        runCatching {
            val domain = sanitizeDomain(rawDomain)
            onTelemetry("[DOH_INIT] Mengirim kueri paralel Cloudflare DoH untuk $domain (A, AAAA, MX, NS, TXT, CAA)...")
            val startNanos = System.nanoTime()
            val types = listOf("A", "AAAA", "MX", "NS", "TXT", "CAA")

            val mainRecords = coroutineScope {
                types.map { recordType ->
                    async { queryDoh(domain, recordType) }
                }.awaitAll().flatten()
            }

            onTelemetry("[EMAIL_SEC] Memeriksa kebijakan anti-spoofing _dmarc.$domain & SPF...")
            val dmarcRecords = queryDoh("_dmarc.$domain", "TXT")
            val allRecords = (mainRecords + dmarcRecords).distinct()

            val spfRecord = allRecords
                .filter { it.type == "TXT" }
                .map { it.data.trim('"') }
                .firstOrNull { it.contains("v=spf1", ignoreCase = true) }

            val dmarcRecord = dmarcRecords
                .map { it.data.trim('"') }
                .firstOrNull { it.contains("v=DMARC1", ignoreCase = true) }

            val caaRecords = allRecords
                .filter { it.type == "CAA" }
                .map { it.data }

            val notes = mutableListOf<String>()
            if (spfRecord == null) {
                notes += "Record SPF tidak ditemukan: domain rentan terhadap spoofing pengirim email."
            } else if (spfRecord.contains("+all")) {
                notes += "SPF mengandung '+all' yang mengizinkan siapa saja mengirim email atas nama domain."
            } else {
                notes += "SPF terkonfigurasi dengan baik."
            }

            if (dmarcRecord == null) {
                notes += "DMARC (_dmarc.$domain) tidak ditemukan: tidak ada kebijakan pelaporan/penolakan spoofing."
            } else if (dmarcRecord.contains("p=none", ignoreCase = true)) {
                notes += "DMARC berada pada mode monitoring (p=none); tingkatkan ke p=quarantine atau p=reject."
            } else {
                notes += "Kebijakan DMARC aktif melindungi integritas email."
            }

            if (caaRecords.isEmpty()) {
                notes += "Record CAA belum diset: CA mana pun dapat menerbitkan sertifikat jika validasi domain berhasil."
            } else {
                notes += "CAA membatasi otoritas penerbit sertifikat TLS (${caaRecords.size} aturan)."
            }

            val elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos)
            onTelemetry("[DOH_DONE] ${allRecords.size} record DNS diselesaikan dalam ${elapsedMs}ms")
            DnsReconResult(
                domain = domain,
                records = allRecords,
                emailAudit = EmailSecurityAudit(
                    hasSpf = spfRecord != null,
                    spfRecord = spfRecord,
                    hasDmarc = dmarcRecord != null,
                    dmarcRecord = dmarcRecord,
                    hasCaa = caaRecords.isNotEmpty(),
                    caaRecords = caaRecords,
                    summaryNotes = notes
                ),
                queryTimeMs = elapsedMs
            )
        }
    }

    suspend fun discoverCtSubdomains(
        rawDomain: String,
        onTelemetry: (String) -> Unit = {}
    ): Result<CtSubdomainResult> = withContext(Dispatchers.IO) {
        runCatching {
            val domain = rootDomain(sanitizeDomain(rawDomain))
            onTelemetry("[CT_LOG] Menghubungi log Certificate Transparency (crt.sh) untuk *.$domain...")
            val startNanos = System.nanoTime()
            val url = "https://crt.sh/?q=%25.$domain&output=json"
            val request = Request.Builder()
                .url(url)
                .header("Accept", "application/json")
                .header("User-Agent", "QwerSec-CT-Recon/2.0")
                .get()
                .build()

            client.newCall(request).execute().use { response ->
                if (!response.isSuccessful) {
                    throw IllegalStateException("CT-Log crt.sh merespons HTTP ${response.code}")
                }
                val rawJson = response.body?.string().orEmpty()
                if (rawJson.isBlank()) {
                    return@use CtSubdomainResult(
                        domain = domain,
                        subdomains = emptyList(),
                        totalCertEntries = 0,
                        queryTimeMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos)
                    )
                }

                val array = JSONArray(rawJson)
                val counts = linkedMapOf<String, Int>()
                for (i in 0 until minOf(array.length(), 400)) {
                    val obj = array.optJSONObject(i) ?: continue
                    val nameValue = obj.optString("name_value")
                    nameValue.split("\n", ",", " ").forEach { rawName ->
                        val cleaned = rawName.trim().lowercase(Locale.US).removePrefix("*.")
                        if (cleaned.endsWith(domain) && cleaned.isNotBlank() && !cleaned.contains(" ")) {
                            counts[cleaned] = (counts[cleaned] ?: 0) + 1
                        }
                    }
                }

                val items = counts.entries
                    .sortedWith(compareByDescending<Map.Entry<String, Int>> { it.value }.thenBy { it.key })
                    .take(40)
                    .map { CtSubdomainItem(hostname = it.key, issuerCount = it.value) }

                CtSubdomainResult(
                    domain = domain,
                    subdomains = items,
                    totalCertEntries = array.length(),
                    queryTimeMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos)
                )
            }
        }
    }

    suspend fun lookupRdapDomain(rawDomain: String): Result<RdapDomainInfo> = withContext(Dispatchers.IO) {
        runCatching {
            val domain = rootDomain(sanitizeDomain(rawDomain))
            val request = Request.Builder()
                .url("https://rdap.org/domain/$domain")
                .header("Accept", "application/rdap+json, application/json")
                .header("User-Agent", "QwerSec-RDAP-Inspector/2.0")
                .get()
                .build()

            client.newCall(request).execute().use { response ->
                if (!response.isSuccessful) {
                    throw IllegalStateException("RDAP lookup merespons HTTP ${response.code} untuk $domain")
                }
                val body = response.body?.string() ?: throw IllegalStateException("Respons RDAP kosong")
                val root = JSONObject(body)

                val statusList = mutableListOf<String>()
                val statusArr = root.optJSONArray("status")
                if (statusArr != null) {
                    for (i in 0 until statusArr.length()) {
                        statusList += statusArr.optString(i)
                    }
                }

                var created: String? = null
                var updated: String? = null
                var expires: String? = null
                val events = root.optJSONArray("events")
                if (events != null) {
                    for (i in 0 until events.length()) {
                        val ev = events.optJSONObject(i) ?: continue
                        val action = ev.optString("eventAction")
                        val date = ev.optString("eventDate").take(10)
                        when {
                            action.equals("registration", true) -> created = date
                            action.equals("last changed", true) -> updated = date
                            action.equals("expiration", true) -> expires = date
                        }
                    }
                }

                var registrar = "Tidak tercantum"
                val entities = root.optJSONArray("entities")
                if (entities != null) {
                    for (i in 0 until entities.length()) {
                        val ent = entities.optJSONObject(i) ?: continue
                        val roles = ent.optJSONArray("roles")?.toString().orEmpty()
                        if (roles.contains("registrar", ignoreCase = true)) {
                            val vcard = ent.optJSONArray("vcardArray")?.optJSONArray(1)
                            if (vcard != null) {
                                for (j in 0 until vcard.length()) {
                                    val prop = vcard.optJSONArray(j) ?: continue
                                    if (prop.optString(0) == "fn") {
                                        registrar = prop.optString(3).ifBlank { registrar }
                                    }
                                }
                            }
                        }
                    }
                }

                val nsList = mutableListOf<String>()
                val nsArr = root.optJSONArray("nameservers")
                if (nsArr != null) {
                    for (i in 0 until nsArr.length()) {
                        nsArr.optJSONObject(i)?.optString("ldhName")?.takeIf { it.isNotBlank() }?.let {
                            nsList += it
                        }
                    }
                }

                val dnssec = root.optJSONObject("secureDNS")?.optBoolean("delegationSigned", false) ?: false

                RdapDomainInfo(
                    domain = domain,
                    registrar = registrar,
                    createdDate = created,
                    updatedDate = updated,
                    expiresDate = expires,
                    statusFlags = statusList,
                    dnssecSigned = dnssec,
                    nameservers = nsList.distinct()
                )
            }
        }
    }

    private fun queryDoh(domain: String, typeLabel: String): List<DnsRecordItem> {
        val url = "https://cloudflare-dns.com/dns-query?name=$domain&type=$typeLabel"
        val request = Request.Builder()
            .url(url)
            .header("Accept", "application/dns-json")
            .get()
            .build()

        return runCatching {
            client.newCall(request).execute().use { response ->
                if (!response.isSuccessful) return emptyList()
                val body = response.body?.string() ?: return emptyList()
                val parsed = dohAdapter.fromJson(body) ?: return emptyList()
                parsed.Answer.orEmpty().map { ans ->
                    DnsRecordItem(
                        name = ans.name.trimEnd('.'),
                        type = dnsTypeName(ans.type, typeLabel),
                        ttl = ans.TTL,
                        data = ans.data
                    )
                }
            }
        }.getOrDefault(emptyList())
    }

    suspend fun probeAuthorizedPorts(rawDomain: String): Result<List<PortScanResult>> = withContext(Dispatchers.IO) {
        runCatching {
            val host = sanitizeDomain(rawDomain)
            val targets = listOf(
                PortProfile(21, "FTP", Severity.HIGH, "Protokol transfer file tidak terenkripsi; gunakan SFTP."),
                PortProfile(22, "SSH", Severity.MEDIUM, "Akses shell remote terbuka; pastikan hanya key-auth & rate-limit."),
                PortProfile(25, "SMTP", Severity.LOW, "Port relay email standar."),
                PortProfile(53, "DNS", Severity.LOW, "Resolver DNS."),
                PortProfile(80, "HTTP", Severity.LOW, "Lalu lintas plaintext; pastikan hanya me-redirect ke HTTPS (443)."),
                PortProfile(443, "HTTPS", Severity.PASS, "Port layanan web terenkripsi TLS standar."),
                PortProfile(3306, "MySQL", Severity.CRITICAL, "Database MySQL terekspos ke publik; batasi via firewall/VPC!"),
                PortProfile(5432, "PostgreSQL", Severity.CRITICAL, "Database PostgreSQL terekspos ke publik; wajib isolasi jaringan!"),
                PortProfile(6379, "Redis", Severity.CRITICAL, "Cache Redis terekspos publik berisiko akses memori tanpa otorisasi!"),
                PortProfile(8080, "HTTP-Alt", Severity.MEDIUM, "Port aplikasi/proxy alternatif; pastikan bukan panel admin internal."),
                PortProfile(8443, "HTTPS-Alt", Severity.LOW, "Port HTTPS alternatif.")
            )

            coroutineScope {
                targets.map { profile ->
                    async { probeSinglePort(host, profile) }
                }.awaitAll().sortedBy { it.port }
            }
        }
    }

    private fun probeSinglePort(host: String, profile: PortProfile): PortScanResult {
        val startNanos = System.nanoTime()
        var isOpen = false
        var banner: String? = null

        runCatching {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(host, profile.port), 1600)
                isOpen = true
                if (profile.port in listOf(21, 22, 25)) {
                    socket.soTimeout = 700
                    runCatching {
                        val reader = BufferedReader(InputStreamReader(socket.getInputStream()))
                        val line = reader.readLine()
                        if (!line.isNullOrBlank()) {
                            banner = line.take(100)
                        }
                    }
                }
            }
        }

        val latencyMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos)
        return PortScanResult(
            port = profile.port,
            serviceName = profile.service,
            isOpen = isOpen,
            latencyMs = latencyMs,
            banner = banner,
            riskNote = if (isOpen) profile.openRiskNote else "Tertutup atau difilter oleh firewall.",
            severity = if (isOpen) profile.openSeverity else Severity.PASS
        )
    }

    fun sanitizeDomain(input: String): String {
        val cleaned = input.trim()
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore("/")
            .substringBefore(":")
            .trim()
        require(cleaned.isNotEmpty() && cleaned.contains(".")) {
            "Masukkan nama domain yang valid (contoh: qwer.dev)"
        }
        return cleaned
    }

    private fun rootDomain(host: String): String {
        val parts = host.split(".")
        return if (parts.size >= 3 && parts.first().equals("www", ignoreCase = true)) {
            parts.drop(1).joinToString(".")
        } else {
            host
        }
    }

    private fun dnsTypeName(typeCode: Int, fallback: String): String = when (typeCode) {
        1 -> "A"
        2 -> "NS"
        5 -> "CNAME"
        6 -> "SOA"
        15 -> "MX"
        16 -> "TXT"
        28 -> "AAAA"
        257 -> "CAA"
        else -> fallback
    }

    private data class PortProfile(
        val port: Int,
        val service: String,
        val openSeverity: Severity,
        val openRiskNote: String
    )
}
