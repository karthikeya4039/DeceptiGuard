package com.example.myapplication

/**
 * Debug-only entry point (not exported). The "Simulate SMS" button sends its
 * TEST_SMS_RECEIVED broadcast here, so the real SMS receiver can require the
 * BROADCAST_SMS permission and cannot be spoofed by other apps.
 */
class SmsTestReceiver : SmsReceiver()
