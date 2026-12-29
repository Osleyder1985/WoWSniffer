#include "wowsniffer/client_build.hpp"
#include "wowsniffer/capture.hpp"
#include <atomic>
#include <chrono>
#include <iostream>
#include <string>
#include <thread>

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
    int result = 0;
    std::thread worker([&] {
        while (!stop.load()) {
            const auto pid = wowsniffer::detect_wow_retail_process();
            if (!pid) {
                std::cout << "Esperando WoW Retail 12.1.7.71586...\\r" << std::flush;
                std::this_thread::sleep_for(std::chrono::seconds(2));
                continue;
            }
            auto connections = wowsniffer::detect_wow_retail_connections(*pid);
            if (connections.empty()) {
                std::cout << "Cliente correcto detectado; esperando conexiones TCP...\\r" << std::flush;
                std::this_thread::sleep_for(std::chrono::seconds(1));
                continue;
            }
            const auto& first = connections.front();
            std::cout << "\nCliente Retail verificado (PID " << *pid << ").\n"
                      << "Interfaz: " << (first.interface_description.empty()
                          ? first.interface_name : first.interface_description) << "\n"
                      << "Conexiones iniciales detectadas: " << connections.size() << "\n"
                      << "Captura continua activada; se vigilaran nuevas conexiones.\n";
            result = wowsniffer::capture_to_pcap(first.interface_name,
                "WoWSniffer-Retail-12.1.7.pcap", "tcp", &stop, *pid);
            return;
        }
    });
    std::string line;
    std::getline(std::cin, line);
    stop.store(true);
    if (worker.joinable()) worker.join();
    std::cout << "\nWoWSniffer finalizado. Resultado: "
              << (result == 0 ? "correcto" : "con errores") << "\n";
    return result;
#endif
}
