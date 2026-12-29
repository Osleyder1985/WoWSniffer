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
    const auto* profile = wowsniffer::find_client_build_profile(71586U);
    std::cout << "==============================================\n"
              << "                 WoWSniffer\n"
              << "==============================================\n"
              << "Objetivo: WoW Retail 12.1.7.71586 (build 71586)\n";
    if (!profile) {
        std::cerr << "No existe el perfil de compilacion solicitado.\n";
        return 1;
    }
    std::cout << "\nDeteccion automatica activada.\n"
              << "Buscando _retail_\\Wow.exe y su conexion TCP activa...\n"
              << "Abre WoW Retail si todavia no esta abierto.\n"
              << "La captura comenzara automaticamente al detectar la conexion.\n"
              << "Pulsa ENTER para salir.\n\n";
    std::atomic_bool stop{false};
    int result = 0;
    std::thread worker([&] {
        while (!stop.load()) {
            const auto found = wowsniffer::detect_wow_retail_connection();
            if (found) {
                std::cout << "\nWoW Retail detectado (PID " << found->process_id << ").\n"
                          << "Interfaz: " << (found->interface_description.empty()
                              ? found->interface_name : found->interface_description) << "\n"
                          << "Conexion: " << found->local_address << " <-> "
                          << found->remote_address << "\nIniciando captura...\n";
                const std::string filter = "tcp and host " + found->local_address +
                                           " and host " + found->remote_address;
                result = wowsniffer::capture_to_pcap(found->interface_name,
                    "WoWSniffer-Retail-12.1.7.pcap", filter, &stop);
                return;
            }
            std::cout << "Esperando al cliente y su conexion...\\r" << std::flush;
            std::this_thread::sleep_for(std::chrono::seconds(2));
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
