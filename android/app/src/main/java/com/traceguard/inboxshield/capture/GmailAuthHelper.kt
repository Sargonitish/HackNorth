package com.traceguard.inboxshield.capture

import android.content.Context
import android.content.Intent
import com.google.android.gms.auth.api.signin.GoogleSignIn
import com.google.android.gms.auth.api.signin.GoogleSignInClient
import com.google.android.gms.auth.api.signin.GoogleSignInOptions
import com.google.android.gms.common.api.ApiException
import com.google.android.gms.common.api.CommonStatusCodes
import com.google.android.gms.common.api.Scope
import com.traceguard.inboxshield.domain.usecase.SyncEmailUseCase

object GmailAuthHelper {

    fun buildSignInClient(context: Context): GoogleSignInClient {
        val gso = GoogleSignInOptions.Builder(GoogleSignInOptions.DEFAULT_SIGN_IN)
            .requestEmail()
            .requestScopes(Scope(SyncEmailUseCase.GMAIL_READONLY_SCOPE))
            .build()
        return GoogleSignIn.getClient(context, gso)
    }

    fun connectedEmail(context: Context): String? =
        GoogleSignIn.getLastSignedInAccount(context)?.email

    fun signOut(context: Context, onComplete: () -> Unit) {
        buildSignInClient(context).signOut().addOnCompleteListener { onComplete() }
    }

    fun parseSignInResult(data: Intent?): Result<String> {
        return try {
            val task = GoogleSignIn.getSignedInAccountFromIntent(data)
            val account = task.getResult(ApiException::class.java)
            Result.success(account.email ?: "Connected")
        } catch (e: ApiException) {
            val msg = when (e.statusCode) {
                CommonStatusCodes.DEVELOPER_ERROR ->
                    "Google Cloud OAuth Client ID or SHA-1 is not configured for com.traceguard.inboxshield (code 10)."
                12501 -> "Google Sign-In was cancelled."
                CommonStatusCodes.NETWORK_ERROR -> "Network error during Google Sign-In."
                else -> "Google Sign-In failed (code ${e.statusCode})."
            }
            Result.failure(IllegalStateException(msg, e))
        } catch (e: Exception) {
            Result.failure(IllegalStateException("Google Sign-In failed: ${e.message ?: "unknown error"}", e))
        }
    }
}
