#pragma once
#ifdef __cplusplus
extern "C" {
#endif
// Blocking. All descriptors transfer to the worker, even on error. Closing
// the other end of the private control socket stops the worker.
int wayline_run(const char *directory, int packets, int control, int owners);
#ifdef __cplusplus
}
#endif
