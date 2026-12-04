#pragma once

#include <cstdint>

// Values and layouts are shared with the daemon and command-line clients.
enum Command {
    START = 1,
    STOP = 2,
    EXIT = 3,
    // sent from daemon
    ZYGOTE_INJECTED = 4,
    DAEMON_SET_INFO = 5,
    DAEMON_SET_ERROR_INFO = 6,
    SYSTEM_SERVER_STARTED = 7,
    REARM = 8
};

/// The control socket's wire format for the commands that carry something: the ones that
/// do not are sent as a bare Command.
struct [[gnu::packed]] CtlMessage {
    Command cmd;
    int length;
    char data[0];
};
static_assert(sizeof(CtlMessage) == 8);

/// The name a command is logged under. Values off the socket may be none of them.
inline const char *name_of(Command cmd) {
    switch (cmd) {
    case START:
        return "start";
    case STOP:
        return "stop";
    case EXIT:
        return "exit";
    case ZYGOTE_INJECTED:
        return "zygote_injected";
    case DAEMON_SET_INFO:
        return "daemon_set_info";
    case DAEMON_SET_ERROR_INFO:
        return "daemon_set_error_info";
    case SYSTEM_SERVER_STARTED:
        return "system_server_started";
    case REARM:
        return "rearm";
    default:
        return "unknown";
    }
}

/// What a rearm achieved. Sent back over the control socket as one byte, so the values are
/// part of that protocol.
enum class RearmResult : uint8_t {
    Failed = 0,
    /// No running target was found.
    NoZygote = 1,
    Injected = 2,
    /// No additional work was needed for the running targets.
    AlreadyHooked = 3,
    /// Work is already in progress; the request has not confirmed completion.
    Injecting = 4,
    /// The existing process needs to be restarted rather than retried in place.
    NeedsRestart = 5,
    // No injection started: retry after observing an idle target again.
    Deferred = 6,
};

inline const char *name_of(RearmResult result) {
    switch (result) {
    case RearmResult::NoZygote:
        return "no zygote";
    case RearmResult::Injected:
        return "injected";
    case RearmResult::AlreadyHooked:
        return "already hooked";
    case RearmResult::Injecting:
        return "injecting";
    case RearmResult::NeedsRestart:
        return "needs restart";
    case RearmResult::Deferred:
        return "deferred";
    default:
        return "failed";
    }
}
