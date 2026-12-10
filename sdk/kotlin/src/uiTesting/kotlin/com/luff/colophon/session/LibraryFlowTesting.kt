package com.luff.colophon.session

import kotlin.time.Duration

/** Give a new library a lifetime on a loopback home or the configured HTTPS staging home. */
fun LibraryFlowSettings.enableTestLibraryExpiry(
    duration: Duration,
    homeBase: String,
    stagingPrefix: String? = System.getenv("COLOPHON_STAGING_PREFIX"),
) {
    testLibraryExpiry = TestLibraryExpiry(duration, homeBase, stagingPrefix)
}
