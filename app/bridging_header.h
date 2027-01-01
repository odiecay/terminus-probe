#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Initializes kernel read/write and optionally runs the RemoteCall overlay.
/// Both modes restore their temporary kernel state before reporting success.
void DemoRun(BOOL remoteCall, void (^completion)(BOOL passed));

/// Initializes kernel read/write, reads the AGX/Sptm probe targets, drives
/// Metal queue create/destroy + idle/wake, and returns a text report.
/// mode: "full" (everything), "metal" (AGX reads + Metal, no SPTM reads),
/// "churn" (IOUAT globals/regions + iouat_debug telemetry + AGXAccelerator
/// churn, no SPTM reads), "ctxid" (same IOUAT telemetry + Metal submit/release
/// phase without the sustained storm), "reads" (KRW reads only), "sptm"
/// (SPTM reads only).
/// Each line is appended to Documents/probe-report.txt as it is produced.
void ProbeRun(NSString* mode, void (^completion)(BOOL passed, NSString* report));

NS_ASSUME_NONNULL_END
