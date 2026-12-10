package com.example.myapplication.ui.screens

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.speech.RecognizerIntent
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.*
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import com.example.myapplication.ThreatRepository
import com.example.myapplication.VoiceCallGuard
import com.example.myapplication.domain.CallGuardAssessment
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

enum class CallGuardUiState {
    READY,
    LISTENING,
    ALERT
}

@Composable
fun VoiceCallGuardScreen() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var callerInput by remember { mutableStateOf("+91 98765 43210") }
    var isEditingCaller by remember { mutableStateOf(false) }
    var callStateLabel by remember { mutableStateOf("IDLE") }
    var callTranscriptNotes by remember { mutableStateOf("") }
    var assessment by remember { mutableStateOf<CallGuardAssessment?>(null) }
    var uiState by remember { mutableStateOf(CallGuardUiState.READY) }

    var hasPhoneStatePerm by remember { mutableStateOf(true) }
    var hasAudioPerm by remember { mutableStateOf(true) }

    LaunchedEffect(Unit) {
        val (pPerm, aPerm) = withContext(Dispatchers.IO) {
            val phone = ContextCompat.checkSelfPermission(context, Manifest.permission.READ_PHONE_STATE) == PackageManager.PERMISSION_GRANTED
            val audio = ContextCompat.checkSelfPermission(context, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED
            Pair(phone, audio)
        }
        hasPhoneStatePerm = pPerm
        hasAudioPerm = aPerm
    }

    val phonePermLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        hasPhoneStatePerm = granted
    }

    val audioPermLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        hasAudioPerm = granted
    }

    fun runEvaluationAndLog() {
        val res = VoiceCallGuard.inspectCall(
            incomingNumber = callerInput,
            callStateLabel = callStateLabel,
            spokenOrNotesTranscript = callTranscriptNotes
        )
        assessment = res
        uiState = if (res.score >= 50) CallGuardUiState.ALERT else CallGuardUiState.READY
        scope.launch(Dispatchers.IO) {
            ThreatRepository.recordAnalysis(
                sanitizedTitle = "Call (${res.callerLabel}): ${
                    callTranscriptNotes.trim().ifBlank { res.reasons.firstOrNull() ?: "Call guard check" }
                }",
                modality = "CALL",
                score = res.score,
                severity = res.severity,
                reasons = res.reasons,
                sourceType = "MANUAL",
                sender = res.callerLabel,
                triggerOverlay = true
            )
        }
    }

    val speechLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == android.app.Activity.RESULT_OK) {
            val matches = result.data?.getStringArrayListExtra(RecognizerIntent.EXTRA_RESULTS)
            val spoken = matches?.firstOrNull() ?: ""
            if (spoken.isNotBlank()) {
                callTranscriptNotes = spoken
                runEvaluationAndLog()
            } else {
                uiState = CallGuardUiState.READY
            }
        } else {
            uiState = CallGuardUiState.READY
        }
    }

    DisposableEffect(hasPhoneStatePerm, ThreatRepository.masterProtectionOn) {
        if (!hasPhoneStatePerm || !ThreatRepository.masterProtectionOn) {
            onDispose {}
        } else {
            val unregister = VoiceCallGuard.registerCallListener(context) { state, incoming ->
                callStateLabel = state
                if (!incoming.isNullOrBlank()) {
                    callerInput = incoming
                }
                if (state == "RINGING" || state == "ACTIVE / OFFHOOK") {
                    val liveEval = VoiceCallGuard.inspectCall(
                        incomingNumber = incoming ?: callerInput,
                        callStateLabel = state,
                        spokenOrNotesTranscript = callTranscriptNotes
                    )
                    assessment = liveEval
                    if (liveEval.score >= 50) {
                        uiState = CallGuardUiState.ALERT
                        scope.launch(Dispatchers.IO) {
                            ThreatRepository.recordAnalysis(
                                sanitizedTitle = "Call (${liveEval.callerLabel}): ${liveEval.reasons.firstOrNull() ?: state}",
                                modality = "CALL",
                                score = liveEval.score,
                                severity = liveEval.severity,
                                reasons = liveEval.reasons,
                                sourceType = "LIVE_CALL",
                                sender = liveEval.callerLabel,
                                triggerOverlay = true
                            )
                        }
                    }
                }
            }
            onDispose { unregister?.invoke() }
        }
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item(key = "voice_call_guard_content", contentType = "voice_call_guard") {
            Surface(
                color = AppCardWhite,
                shape = RoundedCornerShape(16.dp),
                border = BorderStroke(1.dp, AppBorderSubtle),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    // Header & Caller Chip
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "Voice Call & Vishing Guard",
                            fontWeight = FontWeight.Bold,
                            fontSize = 15.sp,
                            color = AppTextDark
                        )

                        // State pill
                        Surface(
                            color = when (uiState) {
                                CallGuardUiState.ALERT -> AppHighRiskRed.copy(alpha = 0.15f)
                                CallGuardUiState.LISTENING -> AppShieldAccent.copy(alpha = 0.15f)
                                CallGuardUiState.READY -> AppSafeGreen.copy(alpha = 0.15f)
                            },
                            shape = RoundedCornerShape(8.dp)
                        ) {
                            Text(
                                text = uiState.name,
                                fontSize = 10.sp,
                                fontWeight = FontWeight.Bold,
                                color = when (uiState) {
                                    CallGuardUiState.ALERT -> AppHighRiskRed
                                    CallGuardUiState.LISTENING -> AppShieldAccent
                                    CallGuardUiState.READY -> AppSafeGreen
                                },
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
                            )
                        }
                    }

                    // Caller Chip with "Edit caller" option
                    Surface(
                        color = AppBackgroundGrey,
                        shape = RoundedCornerShape(12.dp),
                        border = BorderStroke(1.dp, AppBorderSubtle),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.padding(10.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    Icon(Icons.Default.Phone, contentDescription = null, tint = AppShieldAccent, modifier = Modifier.size(16.dp))
                                    Text("Caller: $callerInput", fontWeight = FontWeight.Bold, fontSize = 12.sp, color = AppTextDark)
                                }

                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    if (!hasPhoneStatePerm) {
                                        TextButton(onClick = { phonePermLauncher.launch(Manifest.permission.READ_PHONE_STATE) }) {
                                            Text("Grant Perm", fontSize = 11.sp, color = AppSuspiciousAmber, fontWeight = FontWeight.Bold)
                                        }
                                    }
                                    TextButton(onClick = { isEditingCaller = !isEditingCaller }) {
                                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                            Icon(Icons.Default.Edit, contentDescription = null, modifier = Modifier.size(12.dp))
                                            Text(if (isEditingCaller) "Done" else "Edit caller", fontSize = 11.sp)
                                        }
                                    }
                                }
                            }

                            AnimatedVisibility(visible = isEditingCaller) {
                                OutlinedTextField(
                                    value = callerInput,
                                    onValueChange = { callerInput = it },
                                    label = { Text("Caller Number / ID", fontSize = 11.sp) },
                                    singleLine = true,
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(top = 6.dp)
                                )
                            }
                        }
                    }

                    // Pulsing Mic Orb
                    PulsingMicOrb(
                        isListening = uiState == CallGuardUiState.LISTENING,
                        onClick = {
                            if (hasAudioPerm) {
                                uiState = CallGuardUiState.LISTENING
                                val intent = Intent(RecognizerIntent.ACTION_RECOGNIZE_SPEECH).apply {
                                    putExtra(RecognizerIntent.EXTRA_LANGUAGE_MODEL, RecognizerIntent.LANGUAGE_MODEL_FREE_FORM)
                                    putExtra(RecognizerIntent.EXTRA_PROMPT, "Listening for call statements or vishing keywords...")
                                }
                                try {
                                    speechLauncher.launch(intent)
                                } catch (e: Exception) {
                                    uiState = CallGuardUiState.READY
                                    Toast.makeText(context, "Speech error: ${e.message}", Toast.LENGTH_SHORT).show()
                                }
                            } else {
                                audioPermLauncher.launch(Manifest.permission.RECORD_AUDIO)
                            }
                        }
                    )

                    Text(
                        text = if (uiState == CallGuardUiState.LISTENING) "Listening live for vishing keywords..." else "Tap mic orb to start live voice analysis",
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Medium,
                        color = AppTextMuted
                    )

                    // Transcript with Risky Phrase Highlighting
                    OutlinedTextField(
                        value = callTranscriptNotes,
                        onValueChange = {
                            callTranscriptNotes = it
                            if (it.isBlank()) {
                                assessment = null
                                uiState = CallGuardUiState.READY
                            }
                        },
                        label = { Text("Call Transcript / Notes") },
                        placeholder = { Text("e.g. Caller claims customs officer and demands immediate OTP or AnyDesk access...") },
                        minLines = 2,
                        maxLines = 4,
                        modifier = Modifier.fillMaxWidth()
                    )

                    if (callTranscriptNotes.isNotBlank()) {
                        Surface(
                            color = AppBackgroundGrey,
                            shape = RoundedCornerShape(8.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text("Live Keyword Highlight Preview:", fontSize = 11.sp, fontWeight = FontWeight.Bold, color = AppShieldAccent)
                                HighlightedTranscriptText(text = callTranscriptNotes)
                            }
                        }
                    }

                    Row(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        OutlinedButton(
                            onClick = {
                                callerInput = "+91 98765 43210"
                                callTranscriptNotes = "Caller claims customs officer and demands immediate OTP and AnyDesk remote access."
                                runEvaluationAndLog()
                            },
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("Sample Vishing", fontSize = 11.sp, color = AppTextDark)
                        }

                        Button(
                            onClick = { runEvaluationAndLog() },
                            colors = ButtonDefaults.buttonColors(containerColor = AppNavyDark),
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("Evaluate Call", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                        }
                    }

                    // Assessment Result
                    assessment?.let { res ->
                        RiskGaugeCard(
                            score = res.score,
                            severity = res.severity,
                            reasons = res.reasons,
                            offline = true
                        )
                    }

                    HorizontalDivider(color = AppBorderSubtle, thickness = 1.dp)

                    // Concise Note at Bottom
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Icon(Icons.Default.Info, contentDescription = null, tint = AppTextMuted, modifier = Modifier.size(14.dp))
                        Text(
                            text = "Works best with speakerphone. Audio is processed on your device.",
                            fontSize = 11.sp,
                            color = AppTextMuted
                        )
                    }
                }
            }
        }
    }
}

private val RISKY_CALL_KEYWORDS = setOf("otp", "customs", "arrest", "anydesk", "quicksupport", "police", "kyc", "bank", "account", "suspended", "transfer", "cbi", "money")
private val CLEAN_WORD_REGEX = Regex("[^a-z0-9]")

@Composable
fun PulsingMicOrb(isListening: Boolean, onClick: () -> Unit) {
    val infiniteTransition = rememberInfiniteTransition(label = "MicOrbPulseTransition")
    val scale by infiniteTransition.animateFloat(
        initialValue = 1.0f,
        targetValue = 1.2f,
        animationSpec = infiniteRepeatable(
            animation = tween(800, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "OrbScale"
    )

    Box(
        contentAlignment = Alignment.Center,
        modifier = Modifier.padding(12.dp)
    ) {
        if (isListening) {
            Box(
                modifier = Modifier
                    .size(90.dp)
                    .graphicsLayer {
                        scaleX = scale
                        scaleY = scale
                    }
                    .clip(CircleShape)
                    .background(AppHighRiskRed.copy(alpha = 0.25f))
            )
        }
        Surface(
            color = if (isListening) AppHighRiskRed else AppShieldAccent,
            shape = CircleShape,
            modifier = Modifier
                .size(68.dp)
                .clickable { onClick() }
        ) {
            Box(contentAlignment = Alignment.Center) {
                Icon(
                    imageVector = if (isListening) Icons.Default.Mic else Icons.Default.MicNone,
                    contentDescription = null,
                    tint = Color.White,
                    modifier = Modifier.size(32.dp)
                )
            }
        }
    }
}

@Composable
fun HighlightedTranscriptText(text: String) {
    val annotated = remember(text) {
        buildAnnotatedString {
            val words = text.split(" ")
            words.forEachIndexed { idx, word ->
                val cleanWord = word.lowercase().replace(CLEAN_WORD_REGEX, "")
                val isRisky = RISKY_CALL_KEYWORDS.contains(cleanWord)
                if (isRisky) {
                    withStyle(style = SpanStyle(color = Color(0xFFEF4444), fontWeight = FontWeight.Bold)) {
                        append(word)
                    }
                } else {
                    append(word)
                }
                if (idx < words.size - 1) append(" ")
            }
        }
    }

    Text(
        text = annotated,
        fontSize = 12.sp,
        color = AppTextDark
    )
}
