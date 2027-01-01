#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Initializes kernel read/write and optionally runs the RemoteCall overlay.
/// Both modes restore their temporary kernel state before reporting success.
void DemoRun(BOOL remoteCall, void (^completion)(BOOL passed));

/// Initializes kernel read/write, reads the AGX/Sptm probe targets, drives
/// Metal queue create/destroy + idle/wake, and returns a text report.
void ProbeRun(void (^completion)(BOOL passed, NSString* report));

NS_ASSUME_NONNULL_END
