package com.butterbuster.browser

import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import org.mozilla.geckoview.GeckoSession
import org.mozilla.geckoview.GeckoView
import uniffi.butterbuster_ffi.FfiRoutingMode

private val NavyBg = Color(0xFF0B1220)
private val SurfaceBg = Color(0xFF111827)
private val ButterGold = Color(0xFFF59E0B)
private val AlertRed = Color(0xFFEF4444)

class MainActivity : ComponentActivity() {
    private var activeSession: GeckoSession? = null
    private var systemDnsShield = false

    private val vpnConsentLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
            if (res.resultCode == RESULT_OK) {
                startVpnService()
            }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val proxyAddr = CoreBridge.startProxy()
        val runtime = PrivacyGeckoEngine.ensureRuntime(this, proxyAddr)
        val initialUri = extractViewUrl(intent) ?: "https://duckduckgo.com"

        activeSession = PrivacyGeckoEngine.newEphemeralSession(runtime).also {
            it.loadUri(initialUri)
        }
        requestVpnPermissionAndStart()

        setContent {
            MaterialTheme(
                colorScheme = darkColorScheme(
                    background = NavyBg,
                    surface = SurfaceBg,
                    primary = ButterGold,
                    error = AlertRed,
                )
            ) {
                ButterBusterScreen(
                    initialSession = activeSession!!,
                    initialUrl = initialUri,
                    onNewSession = {
                        activeSession?.close()
                        val fresh = PrivacyGeckoEngine.newEphemeralSession(runtime)
                        fresh.loadUri("https://duckduckgo.com")
                        activeSession = fresh
                        fresh
                    },
                    onToggleSystemDns = { enabled ->
                        systemDnsShield = enabled
                        requestVpnPermissionAndStart()
                    },
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        extractViewUrl(intent)?.let { url ->
            activeSession?.loadUri(url)
        }
    }

    private fun extractViewUrl(intent: Intent?): String? {
        if (intent?.action != Intent.ACTION_VIEW) return null
        val raw = intent.dataString ?: return null
        return CoreBridge.sanitizeUrl(raw)
    }

    private fun requestVpnPermissionAndStart() {
        val prep = VpnService.prepare(this)
        if (prep != null) {
            vpnConsentLauncher.launch(prep)
        } else {
            startVpnService()
        }
    }

    private fun startVpnService() {
        val svcIntent = Intent(this, ButterBusterVpnService::class.java)
            .setAction(ButterBusterVpnService.ACTION_START)
            .putExtra(ButterBusterVpnService.EXTRA_SYSTEM_DNS_SHIELD, systemDnsShield)
        startService(svcIntent)
    }

    override fun onDestroy() {
        activeSession?.close()
        CoreBridge.shredState()
        CoreBridge.stopProxy()
        super.onDestroy()
    }
}

@Composable
private fun ButterBusterScreen(
    initialSession: GeckoSession,
    initialUrl: String,
    onNewSession: () -> GeckoSession,
    onToggleSystemDns: (Boolean) -> Unit,
) {
    var session by remember { mutableStateOf(initialSession) }
    var urlInput by remember { mutableStateOf(initialUrl) }
    var blockedCount by remember { mutableLongStateOf(CoreBridge.stats().totalBlocked.toLong()) }
    var showShield by remember { mutableStateOf(false) }
    var sysDns by remember { mutableStateOf(false) }

    fun navigate() {
        val clean = CoreBridge.sanitizeUrl(urlInput.trim())
        urlInput = clean
        session.loadUri(clean)
        blockedCount = CoreBridge.stats().totalBlocked.toLong()
    }

    Surface(modifier = Modifier.fillMaxSize().background(NavyBg)) {
        Column(modifier = Modifier.fillMaxSize()) {
            Row(
                modifier = Modifier.fillMaxWidth().background(SurfaceBg).padding(8.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                OutlinedTextField(
                    value = urlInput,
                    onValueChange = { urlInput = it },
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                    keyboardOptions = KeyboardOptions(imeAction = ImeAction.Go),
                    keyboardActions = KeyboardActions(onGo = { navigate() }),
                )
                Button(
                    onClick = {
                        blockedCount = CoreBridge.stats().totalBlocked.toLong()
                        showShield = !showShield
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = ButterGold, contentColor = NavyBg),
                ) {
                    Text("$blockedCount")
                }
            }

            if (showShield) {
                Row(
                    modifier = Modifier.fillMaxWidth().background(SurfaceBg).padding(horizontal = 8.dp, vertical = 6.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Button(onClick = { CoreBridge.setRoutingMode(FfiRoutingMode.FastEncrypted) }) { Text("Fast") }
                    Button(onClick = { CoreBridge.rotateCircuit() }) { Text("Rotate") }
                    Button(onClick = {
                        sysDns = !sysDns
                        onToggleSystemDns(sysDns)
                    }) { Text(if (sysDns) "DNS:All" else "DNS:App") }
                    Button(
                        onClick = {
                            CoreBridge.shredState()
                            session = onNewSession()
                            urlInput = "https://duckduckgo.com"
                            blockedCount = 0L
                            showShield = false
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = AlertRed),
                    ) { Text("Shred") }
                }
            }

            AndroidView(
                factory = { ctx -> GeckoView(ctx).apply { setSession(session) } },
                update = { view -> if (view.session !== session) view.setSession(session) },
                modifier = Modifier.weight(1f).fillMaxWidth(),
            )
        }
    }
}
