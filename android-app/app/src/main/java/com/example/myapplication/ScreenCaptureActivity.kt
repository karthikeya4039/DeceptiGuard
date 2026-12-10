package com.example.myapplication

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.media.projection.MediaProjectionManager
import android.os.Bundle

class ScreenCaptureActivity : Activity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val mode = intent.getStringExtra(EXTRA_SCAN_MODE) ?: "BOTH"
        FloatingScannerService.sScanMode = mode

        try {
            val manager = getSystemService(MEDIA_PROJECTION_SERVICE) as MediaProjectionManager
            @Suppress("DEPRECATION")
            startActivityForResult(manager.createScreenCaptureIntent(), REQUEST_CODE_CAPTURE)
        } catch (_: Exception) {
            FloatingScannerService.isScanInProgress = false
            finish()
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQUEST_CODE_CAPTURE) {
            if (resultCode == RESULT_OK && data != null) {
                FloatingScannerService.handleScreenCaptureResult(
                    this,
                    resultCode,
                    data,
                    FloatingScannerService.sScanMode
                )
            } else {
                FloatingScannerService.isScanInProgress = false
            }
        }
        finish()
        overridePendingTransition(0, 0)
    }

    companion object {
        private const val EXTRA_SCAN_MODE = "scan_mode"
        private const val REQUEST_CODE_CAPTURE = 1001

        fun startCaptureRequest(context: Context, mode: String = "BOTH") {
            val intent = Intent(context, ScreenCaptureActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_NO_ANIMATION)
                putExtra(EXTRA_SCAN_MODE, mode)
            }
            context.startActivity(intent)
        }
    }
}