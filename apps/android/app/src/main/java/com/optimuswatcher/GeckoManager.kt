package com.optimuswatcher

import android.content.Context
import org.mozilla.geckoview.GeckoRuntime
import org.mozilla.geckoview.GeckoSession

/**
 * Manages the Mozilla GeckoView runtime and browser sessions.
 * Preserves default TLS certificate validation (never bypasses security errors).
 */
class GeckoManager(context: Context) {
    val runtime: GeckoRuntime = GeckoRuntime.create(context.applicationContext)
    val session: GeckoSession = GeckoSession()

    init {
        session.open(runtime)
    }

    fun loadUrl(url: String) {
        if (url.startsWith("https://") || url.startsWith("http://")) {
            session.loadUri(url)
        }
    }

    fun goBack() = session.goBack()
    fun goForward() = session.goForward()
    fun reload() = session.reload()

    fun close() {
        session.close()
    }
}

