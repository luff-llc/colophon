import ColophonListeningKit

// The Swift binding of the core (ColophonKit, re-exported by ColophonSession) declares records with the same names as
// the listening kit's public types. A module's own declarations shadow imported ones, so these name the kit's.
typealias NowPlayingAnchor = ColophonListeningKit.NowPlayingAnchor
typealias NowPlayingOptions = ColophonListeningKit.NowPlayingOptions
typealias NowPlayingPlayback = ColophonListeningKit.NowPlayingPlayback
typealias NowPlayingHandoffPolicy = ColophonListeningKit.NowPlayingHandoffPolicy
typealias NowPlayingProjection = ColophonListeningKit.NowPlayingProjection
