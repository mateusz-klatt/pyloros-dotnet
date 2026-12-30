#include "proxy_cli.hpp"

#include <chrono>
#include <cstdlib>
#include <functional>
#include <iostream>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

// Test-only proxy executable linked directly against the pinned core src/proxy_cli.cpp.
// It uses a simulated reader with no PC/SC hardware contact:
//   - list_readers returns the exact configured test reader name so startup reaches `ready`,
//   - watch_status returns an empty baseline before on_reserved, then unavailable after
//     a valid `displayed` acknowledgement so CI deterministically distinguishes accepted
//     display acknowledgements (HTTP 503) from rejected ones (HTTP 403).
int main(int argc, char* argv[])
{
    if (argc < 2 || std::string_view(argv[1]) != "serve-proxy") {
        std::cerr << "Usage: pyloros_tray_proxy_harness serve-proxy <args...>\n";
        return 2;
    }

    std::vector<std::string_view> args;
    args.reserve(static_cast<std::size_t>(argc - 2));
    for (int i = 2; i < argc; ++i) {
        args.emplace_back(argv[i]);
    }

    pyloros::ProxyRuntime runtime;
    runtime.list_readers = [] {
        return std::vector<std::string>{"Pyloros Test Reader"};
    };
    runtime.pilot_deps.watch_status =
        [](const std::string&, const std::function<void(const pyloros::ReaderStatusPoll&)>& observe) {
            int polls = 0;
            observe([&polls](std::chrono::milliseconds) {
                return pyloros::ReaderObservation{
                    polls++ == 0 ? pyloros::ReaderCardState::empty : pyloros::ReaderCardState::unavailable,
                    false};
            });
        };
    runtime.command_in = std::shared_ptr<std::istream>(&std::cin, [](std::istream*) {});
    runtime.on_output_stalled = &std::_Exit;

    return pyloros::run_proxy_cli(args, std::cout, std::cerr, std::move(runtime));
}
