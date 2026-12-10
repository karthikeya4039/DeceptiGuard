package com.example.myapplication

import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

object ThreatAnalyzer {
    private const val TAG = "DeceptiGuardAnalyzer"

    data class Analysis(
        val score: Int,
        val severity: String,
        val reasons: List<String>,
        val offline: Boolean
    )

    suspend fun analyze(
        baseUrl: String,
        sender: String,
        sanitizedText: String
    ): Analysis = withContext(Dispatchers.IO) {
        try {
            withTimeout(7000) {
                remote(baseUrl, sender, sanitizedText)
            } ?: LocalHeuristics.analyze(sanitizedText, sender).let {
                Log.w(TAG, "Backend text analysis returned null/error, falling back to local heuristics")
                Analysis(
                    score = it.score,
                    severity = it.severity,
                    reasons = it.reasons + "Scored on-device (server timeout/unreachable)",
                    offline = true
                )
            }
        } catch (e: Exception) {
            Log.e(TAG, "Backend text analysis exception: ${e.javaClass.simpleName}: ${e.message}")
            LocalHeuristics.analyze(sanitizedText, sender).let {
                Analysis(
                    score = it.score,
                    severity = it.severity,
                    reasons = it.reasons + "Scored on-device (server timeout/unreachable)",
                    offline = true
                )
            }
        }
    }

    suspend fun analyzeLink(
        baseUrl: String,
        link: String
    ): Analysis = withContext(Dispatchers.IO) {
        try {
            withTimeout(7000) {
                remoteLink(baseUrl, link)
            } ?: LocalHeuristics.analyze(link, "LinkScan").let {
                Log.w(TAG, "Backend link analysis returned null/error, falling back to local heuristics")
                Analysis(
                    score = it.score,
                    severity = it.severity,
                    reasons = it.reasons + "Scored on-device (server timeout/unreachable)",
                    offline = true
                )
            }
        } catch (e: Exception) {
            Log.e(TAG, "Backend link analysis exception: ${e.javaClass.simpleName}: ${e.message}")
            LocalHeuristics.analyze(link, "LinkScan").let {
                Analysis(
                    score = it.score,
                    severity = it.severity,
                    reasons = it.reasons + "Scored on-device (server timeout/unreachable)",
                    offline = true
                )
            }
        }
    }

    suspend fun analyzeQr(
        baseUrl: String,
        qrPayload: String
    ): Analysis = withContext(Dispatchers.IO) {
        try {
            withTimeout(7000) {
                remoteQr(baseUrl, qrPayload) ?: remoteLink(baseUrl, qrPayload) ?: remote(baseUrl, "QrScan", qrPayload)
            } ?: LocalHeuristics.analyze(qrPayload, "QrScan").let {
                Log.w(TAG, "Backend QR analysis returned null/error, falling back to local heuristics")
                Analysis(
                    score = it.score,
                    severity = it.severity,
                    reasons = it.reasons + "Scored on-device (server timeout/unreachable)",
                    offline = true
                )
            }
        } catch (e: Exception) {
            Log.e(TAG, "Backend QR analysis exception: ${e.javaClass.simpleName}: ${e.message}")
            LocalHeuristics.analyze(qrPayload, "QrScan").let {
                Analysis(
                    score = it.score,
                    severity = it.severity,
                    reasons = it.reasons + "Scored on-device (server timeout/unreachable)",
                    offline = true
                )
            }
        }
    }

    private fun remote(baseUrl: String, sender: String, sanitizedText: String): Analysis? {
        var conn: HttpURLConnection? = null
        val endpoints = listOf(
            "/analyze/sms",
            "/analyze/text",
            "/analyze",
            "/analyze/",
            "/api/analyze/text",
            "/api/analyze",
            "/scan/text",
            "/scan",
            "/check"
        )
        for (endpoint in endpoints) {
            try {
                val targetUrl = URL("${baseUrl.trimEnd('/')}$endpoint")
                Log.d(TAG, "Attempting POST $targetUrl for text/SMS analysis...")
                conn = (targetUrl.openConnection() as HttpURLConnection).apply {
                    requestMethod = "POST"
                    setRequestProperty("Content-Type", "application/json")
                    connectTimeout = 5000
                    readTimeout = 6000
                    doOutput = true
                }
                val payload = JSONObject().apply {
                    put("sender", PiiSanitizer.maskSender(sender))
                    put("message", sanitizedText)
                    put("urls", JSONArray(PiiSanitizer.extractUrls(sanitizedText)))
                }
                conn.outputStream.use { it.write(payload.toString().toByteArray(Charsets.UTF_8)) }

                val responseCode = conn.responseCode
                Log.d(TAG, "Response code $responseCode from $targetUrl")
                if (responseCode == 200) {
                    val json = JSONObject(conn.inputStream.bufferedReader().readText())
                    val arr = json.optJSONArray("reasons")
                    val reasons = buildList {
                        if (arr != null) for (i in 0 until arr.length()) add(arr.getString(i))
                    }
                    return Analysis(
                        score = json.optInt("threat_score", 0),
                        severity = json.optString("severity", "SAFE"),
                        reasons = reasons,
                        offline = false
                    )
                } else {
                    Log.w(TAG, "HTTP $responseCode from endpoint $targetUrl")
                }
            } catch (e: Exception) {
                Log.e(TAG, "Network exception for $endpoint: ${e.javaClass.simpleName}: ${e.message}")
            } finally {
                try { conn?.disconnect() } catch (_: Exception) {}
            }
        }
        return null
    }

    private fun remoteLink(baseUrl: String, link: String): Analysis? {
        var conn: HttpURLConnection? = null
        val endpoints = listOf(
            "/analyze/link",
            "/analyze/url",
            "/analyze/qr",
            "/analyze",
            "/api/analyze/link",
            "/api/analyze",
            "/scan/link",
            "/check"
        )
        for (endpoint in endpoints) {
            try {
                val targetUrl = URL("${baseUrl.trimEnd('/')}$endpoint")
                Log.d(TAG, "Attempting POST $targetUrl for link analysis...")
                conn = (targetUrl.openConnection() as HttpURLConnection).apply {
                    requestMethod = "POST"
                    setRequestProperty("Content-Type", "application/json")
                    connectTimeout = 5000
                    readTimeout = 6000
                    doOutput = true
                }
                val payload = JSONObject().apply {
                    put("url", link)
                    put("message", link)
                }
                conn.outputStream.use { it.write(payload.toString().toByteArray(Charsets.UTF_8)) }

                val responseCode = conn.responseCode
                Log.d(TAG, "Response code $responseCode from $targetUrl")
                if (responseCode == 200) {
                    val json = JSONObject(conn.inputStream.bufferedReader().readText())
                    val arr = json.optJSONArray("reasons")
                    val reasons = buildList {
                        if (arr != null) for (i in 0 until arr.length()) add(arr.getString(i))
                    }
                    return Analysis(
                        score = json.optInt("threat_score", 0),
                        severity = json.optString("severity", "SAFE"),
                        reasons = reasons,
                        offline = false
                    )
                } else {
                    Log.w(TAG, "HTTP $responseCode from endpoint $targetUrl")
                }
            } catch (e: Exception) {
                Log.e(TAG, "Network exception for $endpoint: ${e.javaClass.simpleName}: ${e.message}")
            } finally {
                try { conn?.disconnect() } catch (_: Exception) {}
            }
        }
        return null
    }

    private fun remoteQr(baseUrl: String, qrPayload: String): Analysis? {
        var conn: HttpURLConnection? = null
        val endpoints = listOf(
            "/analyze/qr",
            "/analyze/link",
            "/analyze/url",
            "/analyze/text",
            "/analyze",
            "/api/analyze/qr",
            "/api/analyze",
            "/scan/qr",
            "/check"
        )
        for (endpoint in endpoints) {
            try {
                val targetUrl = URL("${baseUrl.trimEnd('/')}$endpoint")
                Log.d(TAG, "Attempting POST $targetUrl for QR analysis...")
                conn = (targetUrl.openConnection() as HttpURLConnection).apply {
                    requestMethod = "POST"
                    setRequestProperty("Content-Type", "application/json")
                    connectTimeout = 5000
                    readTimeout = 6000
                    doOutput = true
                }
                val payload = JSONObject().apply {
                    put("url", qrPayload)
                    put("qr_payload", qrPayload)
                    put("message", qrPayload)
                    put("sender", "QrScan")
                }
                conn.outputStream.use { it.write(payload.toString().toByteArray(Charsets.UTF_8)) }

                val responseCode = conn.responseCode
                Log.d(TAG, "Response code $responseCode from $targetUrl")
                if (responseCode == 200) {
                    val json = JSONObject(conn.inputStream.bufferedReader().readText())
                    val arr = json.optJSONArray("reasons")
                    val reasons = buildList {
                        if (arr != null) for (i in 0 until arr.length()) add(arr.getString(i))
                    }
                    return Analysis(
                        score = json.optInt("threat_score", 0),
                        severity = json.optString("severity", "SAFE"),
                        reasons = reasons,
                        offline = false
                    )
                } else {
                    Log.w(TAG, "HTTP $responseCode from endpoint $targetUrl")
                }
            } catch (e: Exception) {
                Log.e(TAG, "Network exception for $endpoint: ${e.javaClass.simpleName}: ${e.message}")
            } finally {
                try { conn?.disconnect() } catch (_: Exception) {}
            }
        }
        return null
    }
}
