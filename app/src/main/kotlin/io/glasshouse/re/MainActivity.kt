/*
 * Apk Decompiler Pro
 * Copyright (C) 2026 Ameer Muawiya
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package io.glasshouse.re

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.launch
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.core.view.WindowCompat
import io.glasshouse.re.data.PackageInfo
import io.glasshouse.re.ui.screens.GlasshouseApp

class MainActivity : ComponentActivity() {

    private lateinit var startActivityResultLauncher: ActivityResultLauncher<Intent>
    private var isCopyingFile by mutableStateOf(false)
    private var pendingPackage by mutableStateOf<PackageInfo?>(null)
    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* Permission result handled */ }

    /*
     * Initializes notification permissions, file pickers, theme states, and update check.
     */
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        WindowCompat.enableEdgeToEdge(window)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }

        val rawPrefs = getSharedPreferences(UserPreferences.NAME, Context.MODE_PRIVATE)
        val initialDarkMode = rawPrefs.getBoolean("darkMode", false)
        val initialDynamic = rawPrefs.getBoolean("dynamicColor", false)

        startActivityResultLauncher = registerForActivityResult(
            ActivityResultContracts.StartActivityForResult()
        ) { result ->
            val uri = result.data?.data
            if (result.resultCode == RESULT_OK && uri != null) {
                handlePickedFileUri(uri)
            } else {
                Toast.makeText(this, getString(R.string.landing_activity_toast_no_file_chosen), Toast.LENGTH_SHORT).show()
            }
        }

        setContent {
            /*
             * Тему читает сам GlasshouseApp (SharedPreferences "glasshouse-settings"),
             * поэтому Activity остаётся тонкой: экран, диалог обновления и ожидание копии файла.
             */
            GlasshouseApp(
                pendingPackage = pendingPackage?.filePath,
                onPendingConsumed = { pendingPackage = null }
            )

            if (isCopyingFile) {
                AlertDialog(
                    onDismissRequest = {},
                    title = { Text(stringResource(R.string.landing_activity_dialog_title_please_wait)) },
                    text = {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            CircularProgressIndicator(modifier = Modifier.size(36.dp))
                            Spacer(modifier = Modifier.width(16.dp))
                            Text(stringResource(R.string.landing_activity_dialog_message_copying))
                        }
                    },
                    confirmButton = {}
                )
            }
        }
    }

    /*
     * Launches the system file chooser for selecting APK, APKS, DEX, or JAR files.
     */
    private fun pickFileFromStorage() {
        var intent = Intent(Intent.ACTION_GET_CONTENT)
        intent.type = "*/*"
        intent = Intent.createChooser(intent, getString(R.string.landing_activity_chooser_title))
        startActivityResultLauncher.launch(intent)
    }

    /*
     * Copies selected file from URI to cache and opens decompiler options.
     */
    private fun handlePickedFileUri(uri: Uri) {
        var fileName: String? = null
        if (uri.scheme == "content") {
            val cursor = contentResolver.query(uri, null, null, null, null)
            try {
                if (cursor != null && cursor.moveToFirst()) {
                    val index = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (index >= 0) {
                        fileName = cursor.getString(index)
                    }
                }
            } finally {
                cursor?.close()
            }
        }
        if (fileName == null) {
            val path = uri.path
            val mark = path?.lastIndexOf("/") ?: -1
            if (mark != -1 && path != null) {
                fileName = path.substring(mark + 1)
            }
        }
        val resolvedName = fileName ?: "unknown.apk"

        isCopyingFile = true
        lifecycleScope.launch {
            val pkgInfo = PackageInfo.fromUri(this@MainActivity, uri, resolvedName)
            isCopyingFile = false
            if (pkgInfo != null) {
                io.glasshouse.re.workspace.Workspace.load(this@MainActivity, pkgInfo)
                pendingPackage = pkgInfo
            } else {
                Toast.makeText(this@MainActivity, getString(R.string.cannotDecompileFile), Toast.LENGTH_LONG).show()
            }
        }
    }
}
