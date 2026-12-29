#include "wowsniffer/client_build.hpp"

#include <atomic>
#include <iostream>
#include <limits>
#include <string>
#include <thread>
#include <vector>

#ifdef WOWSNIFFER_WITH_NPCAP
#include "wowsniffer/capture.hpp"
#endif

namespace {

void show_header() {
    std::cout << "\n==============================================\n"
              << "                 WoWSniffer\n"
              << "==============================================\n"
              << "Objetivo: WoW Retail 12.1.7.71586 (build 71586)\n"
              << "Version: 0.2.0\n";
}

int read_choice() {
    std::cout << "\nSelecciona una opcion: ";
    int choice = 0;
    if (!(std::cin >> choice)) {
        std::cin.clear();
        std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
        return -1;
    }
    std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
    return choice;
}

#ifdef WOWSNIFFER_WITH_NPCAP
void show_interfaces() {
    const auto interfaces = wowsniffer::capture_interfaces();
    if (interfaces.empty()) {
        std::cout << "\nNo se encontraron interfaces. Comprueba que Npcap este instalado "
                     "y que la aplicacion tenga permisos.\n";
        return;
    }

    std::cout << "\nInterfaces de red disponibles:\n";
    for (std::size_t i = 0; i < interfaces.size(); ++i) {
        std::cout << "  " << (i + 1) << ") " << interfaces[i].second
                  << "\n     " << interfaces[i].first << "\n";
    }
}

void start_capture() {
    const auto interfaces = wowsniffer::capture_interfaces();
    if (interfaces.empty()) {
        std::cout << "\nNo hay interfaces disponibles. Instala Npcap y vuelve a intentarlo.\n";
        return;
    }

    std::cout << "\nSelecciona la interfaz de red:\n";
    for (std::size_t i = 0; i < interfaces.size(); ++i) {
        std::cout << "  " << (i + 1) << ") "
                  << (interfaces[i].second.empty() ? interfaces[i].first : interfaces[i].second)
                  << "\n";
    }
    std::cout << "Numero (0 para cancelar): ";
    std::size_t selected = 0;
    if (!(std::cin >> selected)) {
        std::cin.clear();
        std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
        std::cout << "Seleccion no valida.\n";
        return;
    }
    std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
    if (selected == 0 || selected > interfaces.size())
        return;

    std::cout << "Nombre del archivo de captura [wow-retail-12.1.7.pcap]: ";
    std::string output;
    std::getline(std::cin, output);
    if (output.empty())
        output = "wow-retail-12.1.7.pcap";
    if (output.size() < 5 || output.substr(output.size() - 5) != ".pcap")
        output += ".pcap";

    std::atomic_bool stop{false};
    int capture_result = 0;
    std::cout << "\nIniciando captura. Deja esta ventana abierta.\n"
              << "Pulsa ENTER cuando quieras detenerla.\n"
              << "Solo se guardan paquetes capturados; la decodificacion Retail aun "
                 "requiere validacion del protocolo.\n\n";
    std::thread worker([&] {
        capture_result = wowsniffer::capture_to_pcap(
            interfaces[selected - 1].first, output, "tcp", &stop);
    });
    std::string line;
    std::getline(std::cin, line);
    stop.store(true);
    if (worker.joinable())
        worker.join();
    std::cout << "\nCaptura finalizada. Resultado: "
              << (capture_result == 0 ? "correcto" : "con errores") << "\n";
}

void analyze_capture() {
    std::cout << "\nRuta del archivo PCAP: ";
    std::string path;
    std::getline(std::cin, path);
    if (path.empty()) {
        std::cout << "No se indico ningun archivo.\n";
        return;
    }
    wowsniffer::analyze_pcap_file(path);
}
#endif

} // namespace

int main() {
    for (;;) {
        show_header();
#ifdef WOWSNIFFER_WITH_NPCAP
        std::cout << "\n  1) Ver interfaces de red\n"
                  << "  2) Iniciar captura de trafico\n"
                  << "  3) Analizar archivo PCAP\n"
                  << "  4) Informacion y compatibilidad\n"
                  << "  0) Salir\n";
#else
        std::cout << "\n  1) Informacion y compatibilidad\n"
                  << "  0) Salir\n"
                  << "\nEsta compilacion no incluye el backend Npcap.\n";
#endif
        const int choice = read_choice();
#ifdef WOWSNIFFER_WITH_NPCAP
        switch (choice) {
        case 1: show_interfaces(); break;
        case 2: start_capture(); break;
        case 3: analyze_capture(); break;
        case 4:
            std::cout << "\nCompatible configurado: Retail 12.1.7.71586 (71586).\n"
                      << "La captura PCAP y el analisis TCP estan disponibles. "
                         "La decodificacion y descifrado de paquetes Retail no se "
                         "consideran implementados ni verificados todavia.\n";
            break;
        case 0: return 0;
        default: std::cout << "Opcion no valida.\n"; break;
        }
#else
        if (choice == 0) return 0;
        if (choice == 1) {
            const auto* profile = wowsniffer::find_client_build_profile(71586U);
            std::cout << "\n";
            if (profile != nullptr)
                std::cout << "Perfil configurado: Retail " << profile->version
                          << " (build " << profile->build << ").\n";
            std::cout << "Captura deshabilitada: esta compilacion no incluye Npcap.\n";
        } else {
            std::cout << "Opcion no valida.\n";
        }
#endif
        std::cout << "\nPulsa ENTER para continuar...";
        std::string pause;
        std::getline(std::cin, pause);
    }
}
