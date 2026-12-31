#include <optional>
#include "wowsniffer/client_build.hpp"
#include "wowsniffer/capture.hpp"
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <filesystem>
#include <chrono>
#include <iostream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

int main(int argc, char** argv) {
#ifndef WOWSNIFFER_WITH_NPCAP
    std::cout << "WoWSniffer requiere la compilacion con Npcap.\n";
    return 1;
#else
    if (argc == 3 && std::string(argv[1]) == "--analyze")
        return wowsniffer::analyze_pcap_file(argv[2]);
    if (argc == 3 && std::string(argv[1]) == "--extract")
        return wowsniffer::extract_tcp_streams_from_pcap(argv[2]);

    constexpr unsigned long target_build = 71586;
    const auto* profile = wowsniffer::find_client_build_profile(target_build);
    std::cout << "==============================================\n"
              << "                 WoWSniffer\n"
              << "==============================================\n"
              << "Objetivo: WoW Retail 12.1.7.71586 (build 71586)\n";
    if (!profile) {
        std::cerr << "No existe el perfil de compilacion solicitado.\n";
        return 1;
    }

    std::cout << "\nComprobando la version del ejecutable y vigilando conexiones\n"
              << "Solo se acepta _retail_\\Wow.exe con version 12.1.7.71586.\n"
              << "Abre WoW Retail si todavia no esta abierto.\n"
              << "Pulsa ENTER para detener el sniffer.\n\n";

    std::atomic_bool stop{false};
    std::atomic_int capture_errors{0};
    std::thread coordinator([&] {
        std::vector<std::thread> capture_workers;
        std::atomic_bool worker_stop{false};
        std::optional<unsigned long> active_pid;

        const auto stop_workers = [&] {
            worker_stop.store(true);
            for (auto& worker : capture_workers)
                if (worker.joinable()) worker.join();
            capture_workers.clear();
        };

        while (!stop.load()) {
            const auto pid = wowsniffer::detect_wow_retail_process();
            if (!pid) {
                if (active_pid) {
                    stop_workers();
                    active_pid.reset();
                }
                std::cout << "Esperando WoW Retail 12.1.7.71586\r" << std::flush;
                std::this_thread::sleep_for(std::chrono::milliseconds(500));
                continue;
            }

            if (!active_pid || *active_pid != *pid) {
                if (active_pid) stop_workers();
                worker_stop.store(false);
                active_pid = pid;
                const auto interfaces = wowsniffer::capture_interfaces();
                if (interfaces.empty()) {
                    std::cerr << "\nNo se encontraron interfaces de captura Npcap.\n";
                    ++capture_errors;
                }

                std::cout << "\nCliente Retail verificado (PID " << *pid << ").\n"
                          << "Preparando captura anticipada antes de que se establezcan conexiones\n";

                std::size_t interface_index = 0;
                for (const auto& [interface_name, description] : interfaces) {
                    if (interface_name.empty()) continue;
                    ++interface_index;
                    const auto interface_label = description.empty() ? interface_name : description;
                    std::string output = "WoWSniffer-Retail-12.1.7";
                    if (interface_index > 1)
                        output += "-interface-" + std::to_string(interface_index);
                    const std::string output_stem = output;
                    output += ".pcap";
                    unsigned session_suffix = 2;
                    while (std::filesystem::exists(output)) {
                        output = output_stem + "-session-" +
                                 std::to_string(session_suffix++) + ".pcap";
                    }

                    std::cout << "Vigilando interfaz " << interface_index << ": "
                              << interface_label << "\n"
                              << "Archivo: " << output << "\n";

                    capture_workers.emplace_back([&, interface_name, output_name = std::move(output),
                                                   process_id = *pid] {
                        if (wowsniffer::capture_to_pcap(interface_name, output_name,
                                "tcp", &worker_stop, process_id) != 0)
                            ++capture_errors;
                    });
                }
            }

            std::this_thread::sleep_for(std::chrono::milliseconds(500));
        }

        stop_workers();
    });
    std::string line;
    std::getline(std::cin, line);
    stop.store(true);
    if (coordinator.joinable()) coordinator.join();

    const auto errors = capture_errors.load();
    std::cout << "\nWoWSniffer finalizado. Capturas con errores: " << errors << "\n";
    return errors == 0 ? 0 : 1;
#endif
}
