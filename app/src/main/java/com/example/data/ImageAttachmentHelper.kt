package com.example.data

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Matrix
import android.net.Uri
import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileOutputStream
import java.util.UUID

object ImageAttachmentHelper {
    private const val TAG = "ImageAttachment"
    private const val MAX_DIMENSION = 1280
    private const val JPEG_QUALITY = 84

    suspend fun saveAndDecode(context: Context, uri: Uri): Pair<String, Bitmap>? =
        withContext(Dispatchers.IO) {
            try {
                val contentResolver = context.contentResolver
                val boundsOpts = BitmapFactory.Options().apply { inJustDecodeBounds = true }
                contentResolver.openInputStream(uri)?.use { stream ->
                    BitmapFactory.decodeStream(stream, null, boundsOpts)
                }

                if (boundsOpts.outWidth <= 0 || boundsOpts.outHeight <= 0) {
                    return@withContext null
                }

                var sampleSize = 1
                while (
                    boundsOpts.outWidth / sampleSize > MAX_DIMENSION * 2 ||
                    boundsOpts.outHeight / sampleSize > MAX_DIMENSION * 2
                ) {
                    sampleSize *= 2
                }

                val decodeOpts = BitmapFactory.Options().apply { inSampleSize = sampleSize }
                val rawBitmap = contentResolver.openInputStream(uri)?.use { stream ->
                    BitmapFactory.decodeStream(stream, null, decodeOpts)
                } ?: return@withContext null

                val scaled = scaleDownIfNeeded(rawBitmap)
                val dir = File(context.filesDir, "attachments").apply { mkdirs() }
                val outFile = File(dir, "img_${UUID.randomUUID()}.jpg")
                FileOutputStream(outFile).use { fos ->
                    scaled.compress(Bitmap.CompressFormat.JPEG, JPEG_QUALITY, fos)
                }
                if (scaled !== rawBitmap) {
                    rawBitmap.recycle()
                }
                outFile.absolutePath to scaled
            } catch (e: Exception) {
                Log.e(TAG, "Failed to decode image attachment", e)
                null
            }
        }

    suspend fun loadBitmapFromPath(path: String): Bitmap? = withContext(Dispatchers.IO) {
        try {
            val file = File(path)
            if (!file.exists()) return@withContext null
            BitmapFactory.decodeFile(file.absolutePath)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to load saved image", e)
            null
        }
    }

    private fun scaleDownIfNeeded(bitmap: Bitmap): Bitmap {
        val width = bitmap.width
        val height = bitmap.height
        val maxSide = maxOf(width, height)
        if (maxSide <= MAX_DIMENSION) return bitmap
        val scale = MAX_DIMENSION.toFloat() / maxSide.toFloat()
        val matrix = Matrix().apply { postScale(scale, scale) }
        return Bitmap.createBitmap(bitmap, 0, 0, width, height, matrix, true)
    }
}
