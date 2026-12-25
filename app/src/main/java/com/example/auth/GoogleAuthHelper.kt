package com.example.auth

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.util.Log
import androidx.credentials.ClearCredentialStateRequest
import androidx.credentials.CredentialManager
import androidx.credentials.CustomCredential
import androidx.credentials.GetCredentialRequest
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.NoCredentialException
import com.example.R
import com.example.data.FirestoreRepository
import com.google.android.libraries.identity.googleid.GetGoogleIdOption
import com.google.android.libraries.identity.googleid.GetSignInWithGoogleOption
import com.google.android.libraries.identity.googleid.GoogleIdTokenCredential
import com.google.android.libraries.identity.googleid.GoogleIdTokenCredential.Companion.TYPE_GOOGLE_ID_TOKEN_CREDENTIAL
import com.google.firebase.Firebase
import com.google.firebase.auth.FirebaseAuthException
import com.google.firebase.auth.GoogleAuthProvider
import com.google.firebase.auth.auth
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.launch
import kotlinx.coroutines.tasks.await
import kotlinx.coroutines.withContext

tailrec fun Context?.findActivity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.findActivity()
    else -> null
}

fun attemptAutoSignIn(
    context: Context,
    credentialManager: CredentialManager,
    scope: CoroutineScope,
    onAuthSuccess: () -> Unit,
    onUnauthenticated: () -> Unit
) {
    if (Firebase.auth.currentUser != null) {
        onAuthSuccess()
        return
    }
    val activity = context.findActivity() ?: run {
        onUnauthenticated()
        return
    }
    val clientId = try {
        context.getString(R.string.default_web_client_id)
    } catch (_: Exception) {
        onUnauthenticated()
        return
    }
    val googleIdOption = GetGoogleIdOption.Builder()
        .setFilterByAuthorizedAccounts(true)
        .setServerClientId(clientId)
        .setAutoSelectEnabled(true)
        .build()
    val request = GetCredentialRequest.Builder()
        .addCredentialOption(googleIdOption)
        .build()
    scope.launch {
        try {
            val cred = credentialManager.getCredential(activity, request).credential
            if (cred is CustomCredential && cred.type == TYPE_GOOGLE_ID_TOKEN_CREDENTIAL) {
                val token = GoogleIdTokenCredential.createFrom(cred.data).idToken
                Firebase.auth.signInWithCredential(GoogleAuthProvider.getCredential(token, null)).await()
                onAuthSuccess()
            } else {
                onUnauthenticated()
            }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            onUnauthenticated()
        }
    }
}

fun onGoogleSignInClicked(
    context: Context,
    credentialManager: CredentialManager,
    scope: CoroutineScope,
    onAuthSuccess: () -> Unit,
    onAuthError: (String) -> Unit,
    onAuthCancelled: (String?) -> Unit
) {
    val activity = context.findActivity() ?: run {
        onAuthError("Kirish oynasini ochib bo'lmadi.")
        return
    }
    val clientId = try {
        context.getString(R.string.default_web_client_id)
    } catch (_: Exception) {
        onAuthError("Ilova kirish sozlamasi topilmadi.")
        return
    }
    val signInOption = GetSignInWithGoogleOption.Builder(serverClientId = clientId).build()
    val request = GetCredentialRequest.Builder()
        .addCredentialOption(signInOption)
        .build()
    scope.launch {
        try {
            val cred = credentialManager.getCredential(activity, request).credential
            if (cred is CustomCredential && cred.type == TYPE_GOOGLE_ID_TOKEN_CREDENTIAL) {
                val token = GoogleIdTokenCredential.createFrom(cred.data).idToken
                Firebase.auth.signInWithCredential(GoogleAuthProvider.getCredential(token, null)).await()
                onAuthSuccess()
            } else {
                onAuthError("Kutilmagan Google hisob ma'lumoti olindi.")
            }
        } catch (e: GetCredentialCancellationException) {
            Log.w("Auth", "Google Sign-In flow cancelled or dismissed: ${e.message}", e)
            val detail = e.message.orEmpty().lowercase()
            val hint = if (detail.contains("reauth") || detail.contains("config") || detail.contains("developer") || detail.contains("10")) {
                "APK imzo kaliti (SHA-1) Google hisob tekshiruvidan o'tmadi. Release APK SHA-1 kalitini konsolda ro'yxatdan o'tkazing."
            } else {
                "Google kirish bekor qilindi yoki APK imzo kaliti (SHA-1) tasdiqlanmagan. Qayta urinib ko'ring."
            }
            onAuthCancelled(hint)
        } catch (e: NoCredentialException) {
            Log.w("Auth", "No Google credential available", e)
            onAuthError("Qurilmada Google hisobi topilmadi. Sozlamalardan Google hisob qo'shing.")
        } catch (e: FirebaseAuthException) {
            Log.e("Auth", "FirebaseAuthException during Google Sign-In: ${e.errorCode}", e)
            onAuthError("Hisobni tasdiqlashda xatolik (${e.errorCode}). Internet va sozlamalarni tekshiring.")
        } catch (e: GetCredentialException) {
            Log.e("Auth", "GetCredentialException: ${e.type} - ${e.message}", e)
            onAuthError("Google xizmati xatoligi: ${e.localizedMessage ?: e.type}")
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Log.e("Auth", "Google Sign-In failed", e)
            onAuthError(e.localizedMessage ?: "Kirishda xatolik yuz berdi.")
        }
    }
}

fun isValidEmailFormat(value: String): Boolean {
    val clean = value.trim()
    val atIdx = clean.indexOf('@')
    return atIdx > 0 && clean.indexOf('.', atIdx) > atIdx + 1 && !clean.contains(' ')
}

fun signInWithEmailPassword(
    emailOrUsername: String,
    password: String,
    scope: CoroutineScope,
    onAuthSuccess: () -> Unit,
    onAuthError: (String) -> Unit
) {
    val cleanInput = emailOrUsername.trim().lowercase()
    if (cleanInput.isEmpty()) {
        onAuthError("Email manzilingizni kiriting.")
        return
    }
    if (!isValidEmailFormat(cleanInput)) {
        onAuthError("Xavfsiz kirish uchun to'liq email manzilingizni kiriting (masalan: ism@gmail.com). Username orqali qidirish o'chirilgan.")
        return
    }
    if (password.length < 6) {
        onAuthError("Parol kamida 6 ta belgidan iborat bo'lishi kerak.")
        return
    }
    scope.launch {
        try {
            Firebase.auth.signInWithEmailAndPassword(cleanInput, password).await()
            onAuthSuccess()
        } catch (e: CancellationException) {
            throw e
        } catch (e: FirebaseAuthException) {
            Log.e("Auth", "Email sign-in error: ${e.errorCode}", e)
            val msg = when (e.errorCode) {
                "ERROR_OPERATION_NOT_ALLOWED" -> "Email va parol orqali kirish konsolda hali yoqilmagan. Hozircha Google orqali kirishdan foydalaning."
                "ERROR_INVALID_CREDENTIAL", "ERROR_WRONG_PASSWORD", "ERROR_USER_NOT_FOUND" -> "Email yoki parol noto'g'ri."
                "ERROR_INVALID_EMAIL" -> "Email manzili noto'g'ri formatda."
                "ERROR_USER_DISABLED" -> "Ushbu hisob vaqtincha bloklangan."
                "ERROR_TOO_MANY_REQUESTS" -> "Juda ko'p urinish. Birozdan so'ng qayta urinib ko'ring."
                else -> "Kirishda xatolik: ${e.localizedMessage ?: e.errorCode}"
            }
            onAuthError(msg)
        } catch (e: Exception) {
            Log.e("Auth", "Email sign-in failed", e)
            onAuthError(e.localizedMessage ?: "Kirishda xatolik yuz berdi.")
        }
    }
}

fun registerWithEmailPassword(
    displayName: String,
    username: String,
    email: String,
    password: String,
    confirmPassword: String,
    scope: CoroutineScope,
    onAuthSuccess: () -> Unit,
    onAuthError: (String) -> Unit
) {
    val cleanName = displayName.trim()
    val cleanUsername = username.trim().removePrefix("@").replace(Regex("[^a-zA-Z0-9._-]"), "")
    val cleanEmail = email.trim().lowercase()
    if (cleanName.length < 2) {
        onAuthError("Ismingiz kamida 2 ta harfdan iborat bo'lsin.")
        return
    }
    if (cleanUsername.isNotEmpty() && cleanUsername.length < 2) {
        onAuthError("Username kamida 2 ta belgidan iborat bo'lsin (harf, raqam, _ yoki .).")
        return
    }
    if (!isValidEmailFormat(cleanEmail)) {
        onAuthError("To'g'ri email manzilini kiriting (masalan: ism@gmail.com).")
        return
    }
    if (password.length < 6) {
        onAuthError("Parol kamida 6 ta belgidan iborat bo'lishi kerak.")
        return
    }
    if (password != confirmPassword) {
        onAuthError("Parollar bir xil emas.")
        return
    }
    scope.launch {
        FirestoreRepository.pendingSignupDisplayName = cleanName
        FirestoreRepository.pendingSignupUsername = cleanUsername.ifBlank { null }
        try {
            val result = Firebase.auth.createUserWithEmailAndPassword(cleanEmail, password).await()
            val user = result.user
            if (user != null) {
                try {
                    val profileUpdates = com.google.firebase.auth.UserProfileChangeRequest.Builder()
                        .setDisplayName(cleanName)
                        .build()
                    user.updateProfile(profileUpdates).await()
                } catch (_: Exception) {
                    // Non-fatal; Firestore profile bootstrap already uses pendingSignupDisplayName
                }
                try {
                    user.sendEmailVerification().await()
                } catch (_: Exception) {
                    // Non-fatal
                }
            }
            onAuthSuccess()
        } catch (e: CancellationException) {
            FirestoreRepository.pendingSignupDisplayName = null
            FirestoreRepository.pendingSignupUsername = null
            throw e
        } catch (e: FirebaseAuthException) {
            FirestoreRepository.pendingSignupDisplayName = null
            FirestoreRepository.pendingSignupUsername = null
            Log.e("Auth", "Email register error: ${e.errorCode}", e)
            val msg = when (e.errorCode) {
                "ERROR_OPERATION_NOT_ALLOWED" -> "Email va parol orqali ro'yxatdan o'tish konsolda hali yoqilmagan. Hozircha Google orqali kiring."
                "ERROR_EMAIL_ALREADY_IN_USE" -> "Bu email allaqachon ro'yxatdan o'tgan. Kirish bo'limiga o'ting."
                "ERROR_WEAK_PASSWORD" -> "Parol juda sodda. Kuchliroq parol tanlang."
                "ERROR_INVALID_EMAIL" -> "Email manzili noto'g'ri formatda."
                else -> "Ro'yxatdan o'tishda xatolik: ${e.localizedMessage ?: e.errorCode}"
            }
            onAuthError(msg)
        } catch (e: Exception) {
            FirestoreRepository.pendingSignupDisplayName = null
            FirestoreRepository.pendingSignupUsername = null
            Log.e("Auth", "Email register failed", e)
            onAuthError(e.localizedMessage ?: "Ro'yxatdan o'tishda xatolik yuz berdi.")
        }
    }
}

fun sendPasswordReset(
    email: String,
    scope: CoroutineScope,
    onSuccess: (String) -> Unit,
    onError: (String) -> Unit
) {
    val cleanEmail = email.trim().lowercase()
    if (!isValidEmailFormat(cleanEmail)) {
        onError("Parolni tiklash uchun avval to'g'ri email manzilingizni kiriting.")
        return
    }
    scope.launch {
        try {
            Firebase.auth.sendPasswordResetEmail(cleanEmail).await()
            onSuccess("Parolni tiklash havolasi $cleanEmail manziliga yuborildi.")
        } catch (e: CancellationException) {
            throw e
        } catch (e: FirebaseAuthException) {
            Log.e("Auth", "Password reset error: ${e.errorCode}", e)
            val msg = when (e.errorCode) {
                "ERROR_OPERATION_NOT_ALLOWED" -> "Email va parol xizmati konsolda hali yoqilmagan."
                "ERROR_USER_NOT_FOUND" -> "Bunday email bilan hisob topilmadi."
                "ERROR_INVALID_EMAIL" -> "Email manzili noto'g'ri formatda."
                else -> "Tiklashda xatolik: ${e.localizedMessage ?: e.errorCode}"
            }
            onError(msg)
        } catch (e: Exception) {
            onError(e.localizedMessage ?: "Parolni tiklashda xatolik yuz berdi.")
        }
    }
}

fun signOutSafely(
    credentialManager: CredentialManager,
    scope: CoroutineScope,
    onComplete: () -> Unit = {}
) {
    scope.launch {
        withContext(NonCancellable) {
            try {
                credentialManager.clearCredentialState(ClearCredentialStateRequest())
            } catch (e: Exception) {
                Log.w("Auth", "Failed to clear credential state: ${e.message}")
            } finally {
                Firebase.auth.signOut()
                onComplete()
            }
        }
    }
}
