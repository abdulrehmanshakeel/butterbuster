package com.butterbuster.browser

import uniffi.butterbuster_ffi.ButterBusterCore
import uniffi.butterbuster_ffi.FfiDohProvider
import uniffi.butterbuster_ffi.FfiRoutingMode
import uniffi.butterbuster_ffi.FfiRuntimeStats

/**
 * Thin Kotlin bridge to Rust `butterbuster-core` (`libbutterbuster_ffi.so`).
 * Zero networking, DNS, blocking, or cryptographic logic lives in Kotlin.
 */
object CoreBridge {
    init {
        System.loadLibrary("butterbuster_ffi")
    }

    private val core: ButterBusterCore by lazy {
        ButterBusterCore(FfiDohProvider.CLOUDFLARE)
    }

    fun startProxy(): String = core.startProxy()

    fun stopProxy() = core.stopProxy()

    fun sanitizeUrl(raw: String): String = core.sanitizeUrl(raw)

    fun stats(): FfiRuntimeStats = core.stats()

    fun rotateCircuit(): ULong = core.rotateCircuit()

    fun shredState() = core.shredState()

    fun setRoutingMode(mode: FfiRoutingMode) = core.setRoutingMode(mode)

    fun validateAccountCode(raw: String): String = core.validateAccountCode(raw)

    fun isPro(): Boolean = core.isPro()

    fun setProActive(active: Boolean) = core.setProActive(active)

    fun privacyShieldJs(): String = core.privacyShieldJs()
}
