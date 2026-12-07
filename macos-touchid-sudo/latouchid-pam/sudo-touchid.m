// Runs as the invoking user; evaluates Touch ID via the public LocalAuthentication
// API, which (unlike SecurityAgent) works while the screen is being captured.
// Usage: sudo-touchid [--watch] [reason]
//   --watch also accepts a paired Apple Watch (and works on Macs with no Touch ID
//   sensor at all, such as a Mac Studio or mini without a Touch ID keyboard).
// exit 0 = authenticated, 1 = refused/unavailable, 2 = timed out.
#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>

static LAPolicy choose_policy(BOOL watch) {
  if (!watch) return LAPolicyDeviceOwnerAuthenticationWithBiometrics;
#if __MAC_OS_X_VERSION_MAX_ALLOWED >= 150000
  if (@available(macOS 15.0, *)) return LAPolicyDeviceOwnerAuthenticationWithBiometricsOrCompanion;
#endif
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
  return LAPolicyDeviceOwnerAuthenticationWithBiometricsOrWatch;
#pragma clang diagnostic pop
}

int main(int argc, const char **argv) {
  @autoreleasepool {
    int i = 1;
    BOOL watch = NO;
    if (i < argc && strcmp(argv[i], "--watch") == 0) { watch = YES; i++; }
    NSString *reason = (i < argc) ? @(argv[i]) : @"run a command as root";
    LAPolicy policy = choose_policy(watch);

    LAContext *ctx = [LAContext new];
    NSError *err = nil;
    if (![ctx canEvaluatePolicy:policy error:&err]) return 1;

    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block BOOL ok = NO;
    [ctx evaluatePolicy:policy
        localizedReason:reason
                  reply:^(BOOL success, NSError *e) { ok = success; dispatch_semaphore_signal(sem); }];

    if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 30ull * NSEC_PER_SEC)) != 0) {
      [ctx invalidate];
      return 2;
    }
    return ok ? 0 : 1;
  }
}
