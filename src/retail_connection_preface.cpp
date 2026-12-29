#include "wowsniffer/retail_connection_preface.hpp"

namespace wowsniffer {

PrefaceResult RetailConnectionPreface::append(
    std::span<const std::uint8_t> bytes) noexcept {
    if (status_ != PrefaceStatus::need_more_data)
        return {status_, 0};

    const std::size_t remaining = expected_.size() - used_;
    const std::size_t compare_size = bytes.size() < remaining ? bytes.size() : remaining;

    for (std::size_t i = 0; i < compare_size; ++i) {
        if (bytes[i] != static_cast<std::uint8_t>(expected_[used_ + i])) {
            status_ = PrefaceStatus::invalid;
            return {status_, 0};
        }
    }

    used_ += compare_size;
    if (used_ == expected_.size()) {
        status_ = PrefaceStatus::matched;
        return {status_, compare_size};
    }

    return {status_, compare_size};
}

void RetailConnectionPreface::reset() noexcept {
    used_ = 0;
    status_ = PrefaceStatus::need_more_data;
}

} // namespace wowsniffer
