package com.optimuswatcher

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import org.mozilla.geckoview.GeckoView

class MainActivity : ComponentActivity() {
    private lateinit var geckoManager: GeckoManager

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        geckoManager = GeckoManager(this)

        setContent {
            var currentUrl by remember { mutableStateOf("https://authorized-lab.example") }
            var isSecure by remember { mutableStateOf(true) }

            DisposableEffect(Unit) {
                val bridge = SecurityBridge(
                    onLocationChanged = { url -> currentUrl = url },
                    onSecurityChanged = { secure, _ -> isSecure = secure }
                )
                geckoManager.session.navigationDelegate = bridge
                geckoManager.session.progressDelegate = bridge
                onDispose { geckoManager.close() }
            }

            MaterialTheme(colorScheme = darkColorScheme()) {
                Column(modifier = Modifier.fillMaxSize()) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(8.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OutlinedTextField(
                            value = currentUrl,
                            onValueChange = { currentUrl = it },
                            modifier = Modifier.weight(1f),
                            singleLine = true,
                            label = { Text(if (isSecure) "HTTPS" else "HTTP / Unverified") }
                        )
                        Button(onClick = { geckoManager.loadUrl(currentUrl) }) {
                            Text("Go")
                        }
                    }

                    AndroidView(
                        factory = { ctx ->
                            GeckoView(ctx).apply {
                                setSession(geckoManager.session)
                            }
                        },
                        modifier = Modifier.weight(1f).fillMaxWidth()
                    )
                }
            }
        }
    }
}

