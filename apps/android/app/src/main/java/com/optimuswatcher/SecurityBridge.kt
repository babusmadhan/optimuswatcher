package com.optimuswatcher

import org.json.JSONObject
import org.mozilla.geckoview.GeckoSession
import java.time.Instant

/**
 * Bridges GeckoView navigation and security-state callbacks
 * to Optimus Watcher's shared passive security observation model.
 */
class SecurityBridge(
    private val onLocationChanged: (String) -> Unit,
    private val onSecurityChanged: (isSecure: Boolean, host: String?) -> Unit,
    private val onObservationJson: ((String) -> Unit)? = null
) : GeckoSession.NavigationDelegate, GeckoSession.ProgressDelegate {

    private var lastUrl: String = ""

    override fun onLocationChange(
        session: GeckoSession,
        url: String?,
        perms: MutableList<GeckoSession.PermissionDelegate.ContentPermission>,
        hasUserGesture: Boolean
    ) {
        if (url != null) {
            lastUrl = url
            onLocationChanged(url)
        }
    }

    override fun onSecurityChange(
        session: GeckoSession,
        securityInfo: GeckoSession.ProgressDelegate.SecurityInformation
    ) {
        onSecurityChanged(securityInfo.isSecure, securityInfo.host)
        if (lastUrl.isNotEmpty() && onObservationJson != null) {
            val tls = JSONObject()
                .put("isHttps", lastUrl.startsWith("https://"))
                .put("hasCertificateError", securityInfo.isException)
                .put("trusted", securityInfo.isSecure && !securityInfo.isException)
            val obs = JSONObject()
                .put("url", lastUrl)
                .put("observedAt", Instant.now().toString())
                .put("tls", tls)
            onObservationJson.invoke(obs.toString())
        }
    }
}
