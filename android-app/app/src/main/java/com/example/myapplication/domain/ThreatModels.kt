package com.example.myapplication.domain

data class ThreatEvent(
    val id: Int,
    val contentHash: String,
    val title: String,
    val modality: String,
    val score: Int,
    val severity: String,
    val reasons: List<String>,
    val time: String,
    val sourceType: String,
    val sender: String,
    val occurrenceCount: Int = 1,
    val isUserOverride: Boolean = false
)

enum class RiskBand(val label: String, val rangeText: String, val minScore: Int) {
    CRITICAL("CRITICAL", "90–100", 90),
    HIGH("HIGH", "80–89", 80),
    MEDIUM("MEDIUM", "60–79", 60),
    LOW("LOW", "50–59", 50),
    SAFE("SAFE", "0–49", 0);

    companion object {
        fun fromScore(score: Int): RiskBand = when {
            score >= 90 -> CRITICAL
            score >= 80 -> HIGH
            score >= 60 -> MEDIUM
            score >= 50 -> LOW
            else -> SAFE
        }
    }
}

data class LinkScanItem(
    val url: String,
    val score: Int,
    val severity: String,
    val reasons: List<String>,
    val offline: Boolean
)

data class QrPayloadInspection(
    val rawValue: String,
    val kind: String,
    val score: Int,
    val severity: String,
    val reasons: List<String>
)

data class ImageScanResult(
    val ocrText: String,
    val sanitizedText: String,
    val qrFindings: List<QrPayloadInspection>,
    val heuristicSignals: List<String>,
    val score: Int,
    val severity: String,
    val reasons: List<String>,
    val offline: Boolean
)

data class CallGuardAssessment(
    val callerLabel: String,
    val callState: String,
    val score: Int,
    val severity: String,
    val reasons: List<String>,
    val scriptSignals: List<String>
)
