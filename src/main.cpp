#include "wowsniffer/client_build.hpp"
#include "wowsniffer/capture.hpp"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <iostream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

int main() {
#ifndef WOWSNIFFER_WITH_NPCAP
    std::cout << "WoWSniffer requiere la compilacion con Npcap.\n";
    return 1;
#else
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

    std::cout << "\nComprobando la version del ejecutable y vigilando conexiones...\n"
              << "Solo se acepta _retail_\\Wow.exe con version 12.1.7.71586.\n"
              << "Abre WoW Retail si todavia no esta abierto.\n"
              << "Pulsa ENTER para detener el sniffer.\n\n";

    std::atomic_bool stop{false};
    std::atomic_int capture_errors{0};
    std::thread coordinator([&] {
        std::vector<std::string> active_interfaces;
        std::vector<std::thread> capture_workers;
        while (!stop.load()) {
            const auto pid = wowsniffer::detect_wow_retail_process();
            if (!pid) {
                std::cout << "Esperando WoW Retail 12.1.7.71586...\r" << std::flush;
                std::this_thread::sleep_for(std::chrono::milliseconds(750));
                continue;
            }

            const auto connections = wowsniffer::detect_wow_retail_connections(*pid);
            if (connections.empty()) {
                std::cout << "Cliente correcto detectado; esperando conexiones TCP...\r" << std::flush;
                std::this_thread::sleep_for(std::chrono::milliseconds(300));
                continue;
            }

            for (const auto& connection : connections) {
                if (connection.interface_name.empty() ||
                    std::find(active_interfaces.begin(), active_interfaces.end(),
                              connection.interface_name) != active_interfaces.end())
                    continue;

                active_interfaces.push_back(connection.interface_name);
                const auto interface_index = active_interfaces.size();
                const auto interface_label = connection.interface_description.empty()
                    ? connection.interface_name : connection.interface_description;
                std::string output = "WoWSniffer-Retail-12.1.7";
                if (interface_index > 1)
                    output += "-interface-" + std::to_string(interface_index);
                output += ".pcap";

                std::cout << "\nCliente Retail verificado (PID " << *pid << ").\n"
                          << "Iniciando captura en interfaz " << interface_index
                          << ": " << interface_label << "\n"
                          << "Conexiones TCP detectadas: " << connections.size() << "\n"
                          << "Archivo: " << output << "\n";

                capture_workers.emplace_back([&, interface_name = connection.interface_name,
                                               output_name = std::move(output), process_id = *pid] {
                    if (wowsniffer::capture_to_pcap(interface_name, output_name,
                            "tcp", &stop, process_id) != 0)
                        ++capture_errors;
                });
            }

            std::this_thread::sleep_for(std::chrono::milliseconds(500));
        }

        for (auto& worker : capture_workers)
            if (worker.joinable()) worker.join();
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
