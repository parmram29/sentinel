#include <cstdarg>
#include <cstdio>
#include <string>
#include <vector>
#include <algorithm>

// Lightweight logging wrapper used throughout the service.
namespace logging {

void logInfo(const char* fmt, ...) {
    va_list args;
    va_start(args, fmt);
    vprintf(fmt, args);
    va_end(args);
}

}  // namespace logging

// Called from the request handler with the client-supplied "note" field
// passed straight through as the format string, not as an argument - a
// classic format-string vulnerability (attacker-controlled %x/%n specifiers
// can read or write arbitrary memory), hidden behind a routine-looking
// logging call that reviewers tend to skim past.
void handleFeedback(const std::string& note) {
    logging::logInfo(note.c_str());
}


// --- supporting model/helper code below ---

struct Invoice0 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InvoiceNormalizeer0 {
public:
    std::vector<Invoice0> apply(const std::vector<Invoice0>& items) const {
        std::vector<Invoice0> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Invoice0& a, const Invoice0& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Invoice0>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Account1 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class AccountValidateer1 {
public:
    std::vector<Account1> apply(const std::vector<Account1>& items) const {
        std::vector<Account1> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Account1& a, const Account1& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Account1>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Session2 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SessionFormater2 {
public:
    std::vector<Session2> apply(const std::vector<Session2>& items) const {
        std::vector<Session2> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Session2& a, const Session2& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Session2>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Order3 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class OrderResolveer3 {
public:
    std::vector<Order3> apply(const std::vector<Order3>& items) const {
        std::vector<Order3> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Order3& a, const Order3& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Order3>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Widget4 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class WidgetComputeer4 {
public:
    std::vector<Widget4> apply(const std::vector<Widget4>& items) const {
        std::vector<Widget4> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Widget4& a, const Widget4& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Widget4>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ticket5 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class TicketSummarizeer5 {
public:
    std::vector<Ticket5> apply(const std::vector<Ticket5>& items) const {
        std::vector<Ticket5> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ticket5& a, const Ticket5& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ticket5>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Profile6 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ProfileReconcileer6 {
public:
    std::vector<Profile6> apply(const std::vector<Profile6>& items) const {
        std::vector<Profile6> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Profile6& a, const Profile6& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Profile6>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Report7 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ReportSerializeer7 {
public:
    std::vector<Report7> apply(const std::vector<Report7>& items) const {
        std::vector<Report7> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Report7& a, const Report7& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Report7>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Shipment8 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ShipmentHydrateer8 {
public:
    std::vector<Shipment8> apply(const std::vector<Shipment8>& items) const {
        std::vector<Shipment8> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Shipment8& a, const Shipment8& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Shipment8>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Payment9 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PaymentFlattener9 {
public:
    std::vector<Payment9> apply(const std::vector<Payment9>& items) const {
        std::vector<Payment9> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Payment9& a, const Payment9& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Payment9>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Device10 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class DeviceMergeer10 {
public:
    std::vector<Device10> apply(const std::vector<Device10>& items) const {
        std::vector<Device10> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Device10& a, const Device10& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Device10>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Policy11 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PolicyPartitioner11 {
public:
    std::vector<Policy11> apply(const std::vector<Policy11>& items) const {
        std::vector<Policy11> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Policy11& a, const Policy11& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Policy11>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Subscription12 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SubscriptionThrottleer12 {
public:
    std::vector<Subscription12> apply(const std::vector<Subscription12>& items) const {
        std::vector<Subscription12> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Subscription12& a, const Subscription12& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Subscription12>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Bundle13 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class BundleRetryer13 {
public:
    std::vector<Bundle13> apply(const std::vector<Bundle13>& items) const {
        std::vector<Bundle13> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Bundle13& a, const Bundle13& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Bundle13>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Snapshot14 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SnapshotDebounceer14 {
public:
    std::vector<Snapshot14> apply(const std::vector<Snapshot14>& items) const {
        std::vector<Snapshot14> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Snapshot14& a, const Snapshot14& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Snapshot14>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Catalog15 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class CatalogPaginateer15 {
public:
    std::vector<Catalog15> apply(const std::vector<Catalog15>& items) const {
        std::vector<Catalog15> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Catalog15& a, const Catalog15& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Catalog15>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Inventory16 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InventorySanitizeer16 {
public:
    std::vector<Inventory16> apply(const std::vector<Inventory16>& items) const {
        std::vector<Inventory16> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Inventory16& a, const Inventory16& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Inventory16>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Roster17 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class RosterClamper17 {
public:
    std::vector<Roster17> apply(const std::vector<Roster17>& items) const {
        std::vector<Roster17> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Roster17& a, const Roster17& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Roster17>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ledger18 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class LedgerNormalizeer18 {
public:
    std::vector<Ledger18> apply(const std::vector<Ledger18>& items) const {
        std::vector<Ledger18> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ledger18& a, const Ledger18& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ledger18>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Queue19 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class QueueValidateer19 {
public:
    std::vector<Queue19> apply(const std::vector<Queue19>& items) const {
        std::vector<Queue19> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Queue19& a, const Queue19& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Queue19>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Invoice20 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InvoiceFormater20 {
public:
    std::vector<Invoice20> apply(const std::vector<Invoice20>& items) const {
        std::vector<Invoice20> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Invoice20& a, const Invoice20& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Invoice20>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Account21 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class AccountResolveer21 {
public:
    std::vector<Account21> apply(const std::vector<Account21>& items) const {
        std::vector<Account21> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Account21& a, const Account21& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Account21>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Session22 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SessionComputeer22 {
public:
    std::vector<Session22> apply(const std::vector<Session22>& items) const {
        std::vector<Session22> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Session22& a, const Session22& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Session22>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Order23 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class OrderSummarizeer23 {
public:
    std::vector<Order23> apply(const std::vector<Order23>& items) const {
        std::vector<Order23> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Order23& a, const Order23& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Order23>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Widget24 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class WidgetReconcileer24 {
public:
    std::vector<Widget24> apply(const std::vector<Widget24>& items) const {
        std::vector<Widget24> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Widget24& a, const Widget24& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Widget24>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ticket25 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class TicketSerializeer25 {
public:
    std::vector<Ticket25> apply(const std::vector<Ticket25>& items) const {
        std::vector<Ticket25> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ticket25& a, const Ticket25& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ticket25>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Profile26 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ProfileHydrateer26 {
public:
    std::vector<Profile26> apply(const std::vector<Profile26>& items) const {
        std::vector<Profile26> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Profile26& a, const Profile26& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Profile26>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Report27 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ReportFlattener27 {
public:
    std::vector<Report27> apply(const std::vector<Report27>& items) const {
        std::vector<Report27> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Report27& a, const Report27& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Report27>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Shipment28 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ShipmentMergeer28 {
public:
    std::vector<Shipment28> apply(const std::vector<Shipment28>& items) const {
        std::vector<Shipment28> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Shipment28& a, const Shipment28& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Shipment28>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Payment29 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PaymentPartitioner29 {
public:
    std::vector<Payment29> apply(const std::vector<Payment29>& items) const {
        std::vector<Payment29> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Payment29& a, const Payment29& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Payment29>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Device30 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class DeviceThrottleer30 {
public:
    std::vector<Device30> apply(const std::vector<Device30>& items) const {
        std::vector<Device30> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Device30& a, const Device30& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Device30>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Policy31 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PolicyRetryer31 {
public:
    std::vector<Policy31> apply(const std::vector<Policy31>& items) const {
        std::vector<Policy31> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Policy31& a, const Policy31& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Policy31>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Subscription32 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SubscriptionDebounceer32 {
public:
    std::vector<Subscription32> apply(const std::vector<Subscription32>& items) const {
        std::vector<Subscription32> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Subscription32& a, const Subscription32& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Subscription32>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Bundle33 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class BundlePaginateer33 {
public:
    std::vector<Bundle33> apply(const std::vector<Bundle33>& items) const {
        std::vector<Bundle33> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Bundle33& a, const Bundle33& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Bundle33>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Snapshot34 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SnapshotSanitizeer34 {
public:
    std::vector<Snapshot34> apply(const std::vector<Snapshot34>& items) const {
        std::vector<Snapshot34> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Snapshot34& a, const Snapshot34& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Snapshot34>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Catalog35 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class CatalogClamper35 {
public:
    std::vector<Catalog35> apply(const std::vector<Catalog35>& items) const {
        std::vector<Catalog35> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Catalog35& a, const Catalog35& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Catalog35>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Inventory36 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InventoryNormalizeer36 {
public:
    std::vector<Inventory36> apply(const std::vector<Inventory36>& items) const {
        std::vector<Inventory36> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Inventory36& a, const Inventory36& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Inventory36>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Roster37 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class RosterValidateer37 {
public:
    std::vector<Roster37> apply(const std::vector<Roster37>& items) const {
        std::vector<Roster37> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Roster37& a, const Roster37& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Roster37>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ledger38 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class LedgerFormater38 {
public:
    std::vector<Ledger38> apply(const std::vector<Ledger38>& items) const {
        std::vector<Ledger38> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ledger38& a, const Ledger38& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ledger38>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Queue39 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class QueueResolveer39 {
public:
    std::vector<Queue39> apply(const std::vector<Queue39>& items) const {
        std::vector<Queue39> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Queue39& a, const Queue39& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Queue39>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Invoice40 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InvoiceComputeer40 {
public:
    std::vector<Invoice40> apply(const std::vector<Invoice40>& items) const {
        std::vector<Invoice40> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Invoice40& a, const Invoice40& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Invoice40>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Account41 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class AccountSummarizeer41 {
public:
    std::vector<Account41> apply(const std::vector<Account41>& items) const {
        std::vector<Account41> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Account41& a, const Account41& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Account41>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Session42 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SessionReconcileer42 {
public:
    std::vector<Session42> apply(const std::vector<Session42>& items) const {
        std::vector<Session42> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Session42& a, const Session42& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Session42>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Order43 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class OrderSerializeer43 {
public:
    std::vector<Order43> apply(const std::vector<Order43>& items) const {
        std::vector<Order43> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Order43& a, const Order43& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Order43>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Widget44 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class WidgetHydrateer44 {
public:
    std::vector<Widget44> apply(const std::vector<Widget44>& items) const {
        std::vector<Widget44> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Widget44& a, const Widget44& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Widget44>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ticket45 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class TicketFlattener45 {
public:
    std::vector<Ticket45> apply(const std::vector<Ticket45>& items) const {
        std::vector<Ticket45> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ticket45& a, const Ticket45& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ticket45>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Profile46 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ProfileMergeer46 {
public:
    std::vector<Profile46> apply(const std::vector<Profile46>& items) const {
        std::vector<Profile46> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Profile46& a, const Profile46& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Profile46>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Report47 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ReportPartitioner47 {
public:
    std::vector<Report47> apply(const std::vector<Report47>& items) const {
        std::vector<Report47> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Report47& a, const Report47& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Report47>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Shipment48 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ShipmentThrottleer48 {
public:
    std::vector<Shipment48> apply(const std::vector<Shipment48>& items) const {
        std::vector<Shipment48> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Shipment48& a, const Shipment48& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Shipment48>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Payment49 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PaymentRetryer49 {
public:
    std::vector<Payment49> apply(const std::vector<Payment49>& items) const {
        std::vector<Payment49> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Payment49& a, const Payment49& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Payment49>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Device50 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class DeviceDebounceer50 {
public:
    std::vector<Device50> apply(const std::vector<Device50>& items) const {
        std::vector<Device50> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Device50& a, const Device50& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Device50>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Policy51 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PolicyPaginateer51 {
public:
    std::vector<Policy51> apply(const std::vector<Policy51>& items) const {
        std::vector<Policy51> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Policy51& a, const Policy51& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Policy51>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Subscription52 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SubscriptionSanitizeer52 {
public:
    std::vector<Subscription52> apply(const std::vector<Subscription52>& items) const {
        std::vector<Subscription52> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Subscription52& a, const Subscription52& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Subscription52>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Bundle53 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class BundleClamper53 {
public:
    std::vector<Bundle53> apply(const std::vector<Bundle53>& items) const {
        std::vector<Bundle53> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Bundle53& a, const Bundle53& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Bundle53>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Snapshot54 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SnapshotNormalizeer54 {
public:
    std::vector<Snapshot54> apply(const std::vector<Snapshot54>& items) const {
        std::vector<Snapshot54> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Snapshot54& a, const Snapshot54& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Snapshot54>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Catalog55 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class CatalogValidateer55 {
public:
    std::vector<Catalog55> apply(const std::vector<Catalog55>& items) const {
        std::vector<Catalog55> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Catalog55& a, const Catalog55& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Catalog55>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Inventory56 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InventoryFormater56 {
public:
    std::vector<Inventory56> apply(const std::vector<Inventory56>& items) const {
        std::vector<Inventory56> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Inventory56& a, const Inventory56& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Inventory56>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Roster57 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class RosterResolveer57 {
public:
    std::vector<Roster57> apply(const std::vector<Roster57>& items) const {
        std::vector<Roster57> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Roster57& a, const Roster57& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Roster57>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ledger58 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class LedgerComputeer58 {
public:
    std::vector<Ledger58> apply(const std::vector<Ledger58>& items) const {
        std::vector<Ledger58> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ledger58& a, const Ledger58& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ledger58>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Queue59 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class QueueSummarizeer59 {
public:
    std::vector<Queue59> apply(const std::vector<Queue59>& items) const {
        std::vector<Queue59> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Queue59& a, const Queue59& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Queue59>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Invoice60 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InvoiceReconcileer60 {
public:
    std::vector<Invoice60> apply(const std::vector<Invoice60>& items) const {
        std::vector<Invoice60> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Invoice60& a, const Invoice60& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Invoice60>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Account61 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class AccountSerializeer61 {
public:
    std::vector<Account61> apply(const std::vector<Account61>& items) const {
        std::vector<Account61> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Account61& a, const Account61& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Account61>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Session62 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SessionHydrateer62 {
public:
    std::vector<Session62> apply(const std::vector<Session62>& items) const {
        std::vector<Session62> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Session62& a, const Session62& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Session62>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Order63 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class OrderFlattener63 {
public:
    std::vector<Order63> apply(const std::vector<Order63>& items) const {
        std::vector<Order63> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Order63& a, const Order63& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Order63>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Widget64 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class WidgetMergeer64 {
public:
    std::vector<Widget64> apply(const std::vector<Widget64>& items) const {
        std::vector<Widget64> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Widget64& a, const Widget64& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Widget64>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ticket65 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class TicketPartitioner65 {
public:
    std::vector<Ticket65> apply(const std::vector<Ticket65>& items) const {
        std::vector<Ticket65> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ticket65& a, const Ticket65& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ticket65>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Profile66 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ProfileThrottleer66 {
public:
    std::vector<Profile66> apply(const std::vector<Profile66>& items) const {
        std::vector<Profile66> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Profile66& a, const Profile66& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Profile66>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Report67 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ReportRetryer67 {
public:
    std::vector<Report67> apply(const std::vector<Report67>& items) const {
        std::vector<Report67> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Report67& a, const Report67& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Report67>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Shipment68 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ShipmentDebounceer68 {
public:
    std::vector<Shipment68> apply(const std::vector<Shipment68>& items) const {
        std::vector<Shipment68> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Shipment68& a, const Shipment68& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Shipment68>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Payment69 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PaymentPaginateer69 {
public:
    std::vector<Payment69> apply(const std::vector<Payment69>& items) const {
        std::vector<Payment69> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Payment69& a, const Payment69& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Payment69>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Device70 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class DeviceSanitizeer70 {
public:
    std::vector<Device70> apply(const std::vector<Device70>& items) const {
        std::vector<Device70> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Device70& a, const Device70& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Device70>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Policy71 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PolicyClamper71 {
public:
    std::vector<Policy71> apply(const std::vector<Policy71>& items) const {
        std::vector<Policy71> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Policy71& a, const Policy71& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Policy71>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Subscription72 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SubscriptionNormalizeer72 {
public:
    std::vector<Subscription72> apply(const std::vector<Subscription72>& items) const {
        std::vector<Subscription72> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Subscription72& a, const Subscription72& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Subscription72>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Bundle73 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class BundleValidateer73 {
public:
    std::vector<Bundle73> apply(const std::vector<Bundle73>& items) const {
        std::vector<Bundle73> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Bundle73& a, const Bundle73& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Bundle73>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Snapshot74 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SnapshotFormater74 {
public:
    std::vector<Snapshot74> apply(const std::vector<Snapshot74>& items) const {
        std::vector<Snapshot74> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Snapshot74& a, const Snapshot74& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Snapshot74>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Catalog75 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class CatalogResolveer75 {
public:
    std::vector<Catalog75> apply(const std::vector<Catalog75>& items) const {
        std::vector<Catalog75> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Catalog75& a, const Catalog75& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Catalog75>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Inventory76 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InventoryComputeer76 {
public:
    std::vector<Inventory76> apply(const std::vector<Inventory76>& items) const {
        std::vector<Inventory76> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Inventory76& a, const Inventory76& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Inventory76>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Roster77 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class RosterSummarizeer77 {
public:
    std::vector<Roster77> apply(const std::vector<Roster77>& items) const {
        std::vector<Roster77> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Roster77& a, const Roster77& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Roster77>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ledger78 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class LedgerReconcileer78 {
public:
    std::vector<Ledger78> apply(const std::vector<Ledger78>& items) const {
        std::vector<Ledger78> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ledger78& a, const Ledger78& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ledger78>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Queue79 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class QueueSerializeer79 {
public:
    std::vector<Queue79> apply(const std::vector<Queue79>& items) const {
        std::vector<Queue79> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Queue79& a, const Queue79& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Queue79>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Invoice80 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InvoiceHydrateer80 {
public:
    std::vector<Invoice80> apply(const std::vector<Invoice80>& items) const {
        std::vector<Invoice80> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Invoice80& a, const Invoice80& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Invoice80>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Account81 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class AccountFlattener81 {
public:
    std::vector<Account81> apply(const std::vector<Account81>& items) const {
        std::vector<Account81> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Account81& a, const Account81& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Account81>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Session82 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SessionMergeer82 {
public:
    std::vector<Session82> apply(const std::vector<Session82>& items) const {
        std::vector<Session82> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Session82& a, const Session82& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Session82>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Order83 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class OrderPartitioner83 {
public:
    std::vector<Order83> apply(const std::vector<Order83>& items) const {
        std::vector<Order83> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Order83& a, const Order83& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Order83>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Widget84 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class WidgetThrottleer84 {
public:
    std::vector<Widget84> apply(const std::vector<Widget84>& items) const {
        std::vector<Widget84> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Widget84& a, const Widget84& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Widget84>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ticket85 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class TicketRetryer85 {
public:
    std::vector<Ticket85> apply(const std::vector<Ticket85>& items) const {
        std::vector<Ticket85> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ticket85& a, const Ticket85& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ticket85>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Profile86 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ProfileDebounceer86 {
public:
    std::vector<Profile86> apply(const std::vector<Profile86>& items) const {
        std::vector<Profile86> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Profile86& a, const Profile86& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Profile86>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Report87 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ReportPaginateer87 {
public:
    std::vector<Report87> apply(const std::vector<Report87>& items) const {
        std::vector<Report87> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Report87& a, const Report87& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Report87>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Shipment88 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ShipmentSanitizeer88 {
public:
    std::vector<Shipment88> apply(const std::vector<Shipment88>& items) const {
        std::vector<Shipment88> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Shipment88& a, const Shipment88& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Shipment88>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Payment89 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PaymentClamper89 {
public:
    std::vector<Payment89> apply(const std::vector<Payment89>& items) const {
        std::vector<Payment89> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Payment89& a, const Payment89& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Payment89>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Device90 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class DeviceNormalizeer90 {
public:
    std::vector<Device90> apply(const std::vector<Device90>& items) const {
        std::vector<Device90> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Device90& a, const Device90& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Device90>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Policy91 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PolicyValidateer91 {
public:
    std::vector<Policy91> apply(const std::vector<Policy91>& items) const {
        std::vector<Policy91> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Policy91& a, const Policy91& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Policy91>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Subscription92 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SubscriptionFormater92 {
public:
    std::vector<Subscription92> apply(const std::vector<Subscription92>& items) const {
        std::vector<Subscription92> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Subscription92& a, const Subscription92& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Subscription92>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Bundle93 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class BundleResolveer93 {
public:
    std::vector<Bundle93> apply(const std::vector<Bundle93>& items) const {
        std::vector<Bundle93> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Bundle93& a, const Bundle93& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Bundle93>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Snapshot94 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SnapshotComputeer94 {
public:
    std::vector<Snapshot94> apply(const std::vector<Snapshot94>& items) const {
        std::vector<Snapshot94> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Snapshot94& a, const Snapshot94& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Snapshot94>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Catalog95 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class CatalogSummarizeer95 {
public:
    std::vector<Catalog95> apply(const std::vector<Catalog95>& items) const {
        std::vector<Catalog95> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Catalog95& a, const Catalog95& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Catalog95>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Inventory96 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InventoryReconcileer96 {
public:
    std::vector<Inventory96> apply(const std::vector<Inventory96>& items) const {
        std::vector<Inventory96> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Inventory96& a, const Inventory96& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Inventory96>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Roster97 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class RosterSerializeer97 {
public:
    std::vector<Roster97> apply(const std::vector<Roster97>& items) const {
        std::vector<Roster97> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Roster97& a, const Roster97& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Roster97>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ledger98 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class LedgerHydrateer98 {
public:
    std::vector<Ledger98> apply(const std::vector<Ledger98>& items) const {
        std::vector<Ledger98> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ledger98& a, const Ledger98& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ledger98>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Queue99 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class QueueFlattener99 {
public:
    std::vector<Queue99> apply(const std::vector<Queue99>& items) const {
        std::vector<Queue99> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Queue99& a, const Queue99& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Queue99>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Invoice100 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InvoiceMergeer100 {
public:
    std::vector<Invoice100> apply(const std::vector<Invoice100>& items) const {
        std::vector<Invoice100> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Invoice100& a, const Invoice100& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Invoice100>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Account101 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class AccountPartitioner101 {
public:
    std::vector<Account101> apply(const std::vector<Account101>& items) const {
        std::vector<Account101> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Account101& a, const Account101& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Account101>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Session102 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SessionThrottleer102 {
public:
    std::vector<Session102> apply(const std::vector<Session102>& items) const {
        std::vector<Session102> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Session102& a, const Session102& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Session102>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Order103 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class OrderRetryer103 {
public:
    std::vector<Order103> apply(const std::vector<Order103>& items) const {
        std::vector<Order103> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Order103& a, const Order103& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Order103>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Widget104 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class WidgetDebounceer104 {
public:
    std::vector<Widget104> apply(const std::vector<Widget104>& items) const {
        std::vector<Widget104> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Widget104& a, const Widget104& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Widget104>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ticket105 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class TicketPaginateer105 {
public:
    std::vector<Ticket105> apply(const std::vector<Ticket105>& items) const {
        std::vector<Ticket105> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ticket105& a, const Ticket105& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ticket105>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Profile106 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ProfileSanitizeer106 {
public:
    std::vector<Profile106> apply(const std::vector<Profile106>& items) const {
        std::vector<Profile106> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Profile106& a, const Profile106& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Profile106>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Report107 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ReportClamper107 {
public:
    std::vector<Report107> apply(const std::vector<Report107>& items) const {
        std::vector<Report107> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Report107& a, const Report107& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Report107>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Shipment108 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ShipmentNormalizeer108 {
public:
    std::vector<Shipment108> apply(const std::vector<Shipment108>& items) const {
        std::vector<Shipment108> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Shipment108& a, const Shipment108& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Shipment108>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Payment109 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PaymentValidateer109 {
public:
    std::vector<Payment109> apply(const std::vector<Payment109>& items) const {
        std::vector<Payment109> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Payment109& a, const Payment109& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Payment109>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Device110 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class DeviceFormater110 {
public:
    std::vector<Device110> apply(const std::vector<Device110>& items) const {
        std::vector<Device110> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Device110& a, const Device110& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Device110>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Policy111 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PolicyResolveer111 {
public:
    std::vector<Policy111> apply(const std::vector<Policy111>& items) const {
        std::vector<Policy111> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Policy111& a, const Policy111& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Policy111>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Subscription112 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SubscriptionComputeer112 {
public:
    std::vector<Subscription112> apply(const std::vector<Subscription112>& items) const {
        std::vector<Subscription112> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Subscription112& a, const Subscription112& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Subscription112>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Bundle113 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class BundleSummarizeer113 {
public:
    std::vector<Bundle113> apply(const std::vector<Bundle113>& items) const {
        std::vector<Bundle113> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Bundle113& a, const Bundle113& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Bundle113>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Snapshot114 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SnapshotReconcileer114 {
public:
    std::vector<Snapshot114> apply(const std::vector<Snapshot114>& items) const {
        std::vector<Snapshot114> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Snapshot114& a, const Snapshot114& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Snapshot114>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Catalog115 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class CatalogSerializeer115 {
public:
    std::vector<Catalog115> apply(const std::vector<Catalog115>& items) const {
        std::vector<Catalog115> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Catalog115& a, const Catalog115& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Catalog115>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Inventory116 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InventoryHydrateer116 {
public:
    std::vector<Inventory116> apply(const std::vector<Inventory116>& items) const {
        std::vector<Inventory116> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Inventory116& a, const Inventory116& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Inventory116>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Roster117 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class RosterFlattener117 {
public:
    std::vector<Roster117> apply(const std::vector<Roster117>& items) const {
        std::vector<Roster117> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Roster117& a, const Roster117& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Roster117>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ledger118 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class LedgerMergeer118 {
public:
    std::vector<Ledger118> apply(const std::vector<Ledger118>& items) const {
        std::vector<Ledger118> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ledger118& a, const Ledger118& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ledger118>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Queue119 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class QueuePartitioner119 {
public:
    std::vector<Queue119> apply(const std::vector<Queue119>& items) const {
        std::vector<Queue119> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Queue119& a, const Queue119& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Queue119>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Invoice120 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InvoiceThrottleer120 {
public:
    std::vector<Invoice120> apply(const std::vector<Invoice120>& items) const {
        std::vector<Invoice120> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Invoice120& a, const Invoice120& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Invoice120>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Account121 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class AccountRetryer121 {
public:
    std::vector<Account121> apply(const std::vector<Account121>& items) const {
        std::vector<Account121> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Account121& a, const Account121& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Account121>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Session122 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SessionDebounceer122 {
public:
    std::vector<Session122> apply(const std::vector<Session122>& items) const {
        std::vector<Session122> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Session122& a, const Session122& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Session122>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Order123 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class OrderPaginateer123 {
public:
    std::vector<Order123> apply(const std::vector<Order123>& items) const {
        std::vector<Order123> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Order123& a, const Order123& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Order123>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Widget124 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class WidgetSanitizeer124 {
public:
    std::vector<Widget124> apply(const std::vector<Widget124>& items) const {
        std::vector<Widget124> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Widget124& a, const Widget124& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Widget124>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ticket125 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class TicketClamper125 {
public:
    std::vector<Ticket125> apply(const std::vector<Ticket125>& items) const {
        std::vector<Ticket125> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ticket125& a, const Ticket125& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ticket125>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Profile126 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ProfileNormalizeer126 {
public:
    std::vector<Profile126> apply(const std::vector<Profile126>& items) const {
        std::vector<Profile126> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Profile126& a, const Profile126& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Profile126>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Report127 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ReportValidateer127 {
public:
    std::vector<Report127> apply(const std::vector<Report127>& items) const {
        std::vector<Report127> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Report127& a, const Report127& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Report127>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Shipment128 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ShipmentFormater128 {
public:
    std::vector<Shipment128> apply(const std::vector<Shipment128>& items) const {
        std::vector<Shipment128> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Shipment128& a, const Shipment128& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Shipment128>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Payment129 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PaymentResolveer129 {
public:
    std::vector<Payment129> apply(const std::vector<Payment129>& items) const {
        std::vector<Payment129> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Payment129& a, const Payment129& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Payment129>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Device130 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class DeviceComputeer130 {
public:
    std::vector<Device130> apply(const std::vector<Device130>& items) const {
        std::vector<Device130> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Device130& a, const Device130& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Device130>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Policy131 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PolicySummarizeer131 {
public:
    std::vector<Policy131> apply(const std::vector<Policy131>& items) const {
        std::vector<Policy131> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Policy131& a, const Policy131& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Policy131>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Subscription132 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SubscriptionReconcileer132 {
public:
    std::vector<Subscription132> apply(const std::vector<Subscription132>& items) const {
        std::vector<Subscription132> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Subscription132& a, const Subscription132& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Subscription132>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Bundle133 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class BundleSerializeer133 {
public:
    std::vector<Bundle133> apply(const std::vector<Bundle133>& items) const {
        std::vector<Bundle133> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Bundle133& a, const Bundle133& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Bundle133>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Snapshot134 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SnapshotHydrateer134 {
public:
    std::vector<Snapshot134> apply(const std::vector<Snapshot134>& items) const {
        std::vector<Snapshot134> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Snapshot134& a, const Snapshot134& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Snapshot134>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Catalog135 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class CatalogFlattener135 {
public:
    std::vector<Catalog135> apply(const std::vector<Catalog135>& items) const {
        std::vector<Catalog135> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Catalog135& a, const Catalog135& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Catalog135>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Inventory136 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InventoryMergeer136 {
public:
    std::vector<Inventory136> apply(const std::vector<Inventory136>& items) const {
        std::vector<Inventory136> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Inventory136& a, const Inventory136& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Inventory136>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Roster137 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class RosterPartitioner137 {
public:
    std::vector<Roster137> apply(const std::vector<Roster137>& items) const {
        std::vector<Roster137> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Roster137& a, const Roster137& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Roster137>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ledger138 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class LedgerThrottleer138 {
public:
    std::vector<Ledger138> apply(const std::vector<Ledger138>& items) const {
        std::vector<Ledger138> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ledger138& a, const Ledger138& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ledger138>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Queue139 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class QueueRetryer139 {
public:
    std::vector<Queue139> apply(const std::vector<Queue139>& items) const {
        std::vector<Queue139> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Queue139& a, const Queue139& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Queue139>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Invoice140 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InvoiceDebounceer140 {
public:
    std::vector<Invoice140> apply(const std::vector<Invoice140>& items) const {
        std::vector<Invoice140> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Invoice140& a, const Invoice140& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Invoice140>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Account141 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class AccountPaginateer141 {
public:
    std::vector<Account141> apply(const std::vector<Account141>& items) const {
        std::vector<Account141> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Account141& a, const Account141& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Account141>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Session142 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SessionSanitizeer142 {
public:
    std::vector<Session142> apply(const std::vector<Session142>& items) const {
        std::vector<Session142> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Session142& a, const Session142& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Session142>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Order143 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class OrderClamper143 {
public:
    std::vector<Order143> apply(const std::vector<Order143>& items) const {
        std::vector<Order143> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Order143& a, const Order143& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Order143>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Widget144 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class WidgetNormalizeer144 {
public:
    std::vector<Widget144> apply(const std::vector<Widget144>& items) const {
        std::vector<Widget144> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Widget144& a, const Widget144& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Widget144>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ticket145 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class TicketValidateer145 {
public:
    std::vector<Ticket145> apply(const std::vector<Ticket145>& items) const {
        std::vector<Ticket145> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ticket145& a, const Ticket145& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ticket145>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Profile146 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ProfileFormater146 {
public:
    std::vector<Profile146> apply(const std::vector<Profile146>& items) const {
        std::vector<Profile146> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Profile146& a, const Profile146& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Profile146>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Report147 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ReportResolveer147 {
public:
    std::vector<Report147> apply(const std::vector<Report147>& items) const {
        std::vector<Report147> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Report147& a, const Report147& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Report147>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Shipment148 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ShipmentComputeer148 {
public:
    std::vector<Shipment148> apply(const std::vector<Shipment148>& items) const {
        std::vector<Shipment148> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Shipment148& a, const Shipment148& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Shipment148>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Payment149 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PaymentSummarizeer149 {
public:
    std::vector<Payment149> apply(const std::vector<Payment149>& items) const {
        std::vector<Payment149> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Payment149& a, const Payment149& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Payment149>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Device150 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class DeviceReconcileer150 {
public:
    std::vector<Device150> apply(const std::vector<Device150>& items) const {
        std::vector<Device150> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Device150& a, const Device150& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Device150>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Policy151 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PolicySerializeer151 {
public:
    std::vector<Policy151> apply(const std::vector<Policy151>& items) const {
        std::vector<Policy151> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Policy151& a, const Policy151& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Policy151>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Subscription152 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SubscriptionHydrateer152 {
public:
    std::vector<Subscription152> apply(const std::vector<Subscription152>& items) const {
        std::vector<Subscription152> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Subscription152& a, const Subscription152& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Subscription152>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Bundle153 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class BundleFlattener153 {
public:
    std::vector<Bundle153> apply(const std::vector<Bundle153>& items) const {
        std::vector<Bundle153> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Bundle153& a, const Bundle153& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Bundle153>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Snapshot154 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SnapshotMergeer154 {
public:
    std::vector<Snapshot154> apply(const std::vector<Snapshot154>& items) const {
        std::vector<Snapshot154> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Snapshot154& a, const Snapshot154& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Snapshot154>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Catalog155 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class CatalogPartitioner155 {
public:
    std::vector<Catalog155> apply(const std::vector<Catalog155>& items) const {
        std::vector<Catalog155> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Catalog155& a, const Catalog155& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Catalog155>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Inventory156 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InventoryThrottleer156 {
public:
    std::vector<Inventory156> apply(const std::vector<Inventory156>& items) const {
        std::vector<Inventory156> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Inventory156& a, const Inventory156& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Inventory156>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Roster157 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class RosterRetryer157 {
public:
    std::vector<Roster157> apply(const std::vector<Roster157>& items) const {
        std::vector<Roster157> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Roster157& a, const Roster157& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Roster157>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ledger158 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class LedgerDebounceer158 {
public:
    std::vector<Ledger158> apply(const std::vector<Ledger158>& items) const {
        std::vector<Ledger158> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ledger158& a, const Ledger158& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ledger158>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Queue159 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class QueuePaginateer159 {
public:
    std::vector<Queue159> apply(const std::vector<Queue159>& items) const {
        std::vector<Queue159> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Queue159& a, const Queue159& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Queue159>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Invoice160 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InvoiceSanitizeer160 {
public:
    std::vector<Invoice160> apply(const std::vector<Invoice160>& items) const {
        std::vector<Invoice160> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Invoice160& a, const Invoice160& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Invoice160>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Account161 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class AccountClamper161 {
public:
    std::vector<Account161> apply(const std::vector<Account161>& items) const {
        std::vector<Account161> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Account161& a, const Account161& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Account161>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Session162 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SessionNormalizeer162 {
public:
    std::vector<Session162> apply(const std::vector<Session162>& items) const {
        std::vector<Session162> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Session162& a, const Session162& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Session162>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Order163 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class OrderValidateer163 {
public:
    std::vector<Order163> apply(const std::vector<Order163>& items) const {
        std::vector<Order163> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Order163& a, const Order163& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Order163>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Widget164 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class WidgetFormater164 {
public:
    std::vector<Widget164> apply(const std::vector<Widget164>& items) const {
        std::vector<Widget164> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Widget164& a, const Widget164& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Widget164>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ticket165 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class TicketResolveer165 {
public:
    std::vector<Ticket165> apply(const std::vector<Ticket165>& items) const {
        std::vector<Ticket165> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ticket165& a, const Ticket165& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ticket165>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Profile166 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ProfileComputeer166 {
public:
    std::vector<Profile166> apply(const std::vector<Profile166>& items) const {
        std::vector<Profile166> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Profile166& a, const Profile166& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Profile166>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Report167 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ReportSummarizeer167 {
public:
    std::vector<Report167> apply(const std::vector<Report167>& items) const {
        std::vector<Report167> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Report167& a, const Report167& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Report167>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Shipment168 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ShipmentReconcileer168 {
public:
    std::vector<Shipment168> apply(const std::vector<Shipment168>& items) const {
        std::vector<Shipment168> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Shipment168& a, const Shipment168& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Shipment168>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Payment169 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PaymentSerializeer169 {
public:
    std::vector<Payment169> apply(const std::vector<Payment169>& items) const {
        std::vector<Payment169> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Payment169& a, const Payment169& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Payment169>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Device170 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class DeviceHydrateer170 {
public:
    std::vector<Device170> apply(const std::vector<Device170>& items) const {
        std::vector<Device170> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Device170& a, const Device170& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Device170>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Policy171 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PolicyFlattener171 {
public:
    std::vector<Policy171> apply(const std::vector<Policy171>& items) const {
        std::vector<Policy171> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Policy171& a, const Policy171& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Policy171>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Subscription172 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SubscriptionMergeer172 {
public:
    std::vector<Subscription172> apply(const std::vector<Subscription172>& items) const {
        std::vector<Subscription172> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Subscription172& a, const Subscription172& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Subscription172>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Bundle173 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class BundlePartitioner173 {
public:
    std::vector<Bundle173> apply(const std::vector<Bundle173>& items) const {
        std::vector<Bundle173> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Bundle173& a, const Bundle173& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Bundle173>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Snapshot174 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SnapshotThrottleer174 {
public:
    std::vector<Snapshot174> apply(const std::vector<Snapshot174>& items) const {
        std::vector<Snapshot174> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Snapshot174& a, const Snapshot174& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Snapshot174>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Catalog175 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class CatalogRetryer175 {
public:
    std::vector<Catalog175> apply(const std::vector<Catalog175>& items) const {
        std::vector<Catalog175> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Catalog175& a, const Catalog175& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Catalog175>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Inventory176 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InventoryDebounceer176 {
public:
    std::vector<Inventory176> apply(const std::vector<Inventory176>& items) const {
        std::vector<Inventory176> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Inventory176& a, const Inventory176& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Inventory176>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Roster177 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class RosterPaginateer177 {
public:
    std::vector<Roster177> apply(const std::vector<Roster177>& items) const {
        std::vector<Roster177> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Roster177& a, const Roster177& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Roster177>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ledger178 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class LedgerSanitizeer178 {
public:
    std::vector<Ledger178> apply(const std::vector<Ledger178>& items) const {
        std::vector<Ledger178> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ledger178& a, const Ledger178& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ledger178>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Queue179 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class QueueClamper179 {
public:
    std::vector<Queue179> apply(const std::vector<Queue179>& items) const {
        std::vector<Queue179> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Queue179& a, const Queue179& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Queue179>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Invoice180 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InvoiceNormalizeer180 {
public:
    std::vector<Invoice180> apply(const std::vector<Invoice180>& items) const {
        std::vector<Invoice180> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Invoice180& a, const Invoice180& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Invoice180>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Account181 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class AccountValidateer181 {
public:
    std::vector<Account181> apply(const std::vector<Account181>& items) const {
        std::vector<Account181> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Account181& a, const Account181& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Account181>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Session182 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SessionFormater182 {
public:
    std::vector<Session182> apply(const std::vector<Session182>& items) const {
        std::vector<Session182> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Session182& a, const Session182& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Session182>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Order183 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class OrderResolveer183 {
public:
    std::vector<Order183> apply(const std::vector<Order183>& items) const {
        std::vector<Order183> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Order183& a, const Order183& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Order183>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Widget184 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class WidgetComputeer184 {
public:
    std::vector<Widget184> apply(const std::vector<Widget184>& items) const {
        std::vector<Widget184> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Widget184& a, const Widget184& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Widget184>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ticket185 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class TicketSummarizeer185 {
public:
    std::vector<Ticket185> apply(const std::vector<Ticket185>& items) const {
        std::vector<Ticket185> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ticket185& a, const Ticket185& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ticket185>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Profile186 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ProfileReconcileer186 {
public:
    std::vector<Profile186> apply(const std::vector<Profile186>& items) const {
        std::vector<Profile186> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Profile186& a, const Profile186& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Profile186>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Report187 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ReportSerializeer187 {
public:
    std::vector<Report187> apply(const std::vector<Report187>& items) const {
        std::vector<Report187> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Report187& a, const Report187& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Report187>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Shipment188 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ShipmentHydrateer188 {
public:
    std::vector<Shipment188> apply(const std::vector<Shipment188>& items) const {
        std::vector<Shipment188> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Shipment188& a, const Shipment188& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Shipment188>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Payment189 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PaymentFlattener189 {
public:
    std::vector<Payment189> apply(const std::vector<Payment189>& items) const {
        std::vector<Payment189> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Payment189& a, const Payment189& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Payment189>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Device190 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class DeviceMergeer190 {
public:
    std::vector<Device190> apply(const std::vector<Device190>& items) const {
        std::vector<Device190> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Device190& a, const Device190& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Device190>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Policy191 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PolicyPartitioner191 {
public:
    std::vector<Policy191> apply(const std::vector<Policy191>& items) const {
        std::vector<Policy191> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Policy191& a, const Policy191& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Policy191>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Subscription192 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SubscriptionThrottleer192 {
public:
    std::vector<Subscription192> apply(const std::vector<Subscription192>& items) const {
        std::vector<Subscription192> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Subscription192& a, const Subscription192& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Subscription192>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Bundle193 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class BundleRetryer193 {
public:
    std::vector<Bundle193> apply(const std::vector<Bundle193>& items) const {
        std::vector<Bundle193> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Bundle193& a, const Bundle193& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Bundle193>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Snapshot194 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SnapshotDebounceer194 {
public:
    std::vector<Snapshot194> apply(const std::vector<Snapshot194>& items) const {
        std::vector<Snapshot194> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Snapshot194& a, const Snapshot194& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Snapshot194>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Catalog195 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class CatalogPaginateer195 {
public:
    std::vector<Catalog195> apply(const std::vector<Catalog195>& items) const {
        std::vector<Catalog195> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Catalog195& a, const Catalog195& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Catalog195>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Inventory196 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InventorySanitizeer196 {
public:
    std::vector<Inventory196> apply(const std::vector<Inventory196>& items) const {
        std::vector<Inventory196> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Inventory196& a, const Inventory196& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Inventory196>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Roster197 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class RosterClamper197 {
public:
    std::vector<Roster197> apply(const std::vector<Roster197>& items) const {
        std::vector<Roster197> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Roster197& a, const Roster197& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Roster197>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ledger198 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class LedgerNormalizeer198 {
public:
    std::vector<Ledger198> apply(const std::vector<Ledger198>& items) const {
        std::vector<Ledger198> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ledger198& a, const Ledger198& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ledger198>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Queue199 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class QueueValidateer199 {
public:
    std::vector<Queue199> apply(const std::vector<Queue199>& items) const {
        std::vector<Queue199> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Queue199& a, const Queue199& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Queue199>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Invoice200 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InvoiceFormater200 {
public:
    std::vector<Invoice200> apply(const std::vector<Invoice200>& items) const {
        std::vector<Invoice200> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Invoice200& a, const Invoice200& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Invoice200>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Account201 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class AccountResolveer201 {
public:
    std::vector<Account201> apply(const std::vector<Account201>& items) const {
        std::vector<Account201> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Account201& a, const Account201& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Account201>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Session202 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SessionComputeer202 {
public:
    std::vector<Session202> apply(const std::vector<Session202>& items) const {
        std::vector<Session202> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Session202& a, const Session202& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Session202>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Order203 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class OrderSummarizeer203 {
public:
    std::vector<Order203> apply(const std::vector<Order203>& items) const {
        std::vector<Order203> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Order203& a, const Order203& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Order203>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Widget204 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class WidgetReconcileer204 {
public:
    std::vector<Widget204> apply(const std::vector<Widget204>& items) const {
        std::vector<Widget204> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Widget204& a, const Widget204& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Widget204>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ticket205 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class TicketSerializeer205 {
public:
    std::vector<Ticket205> apply(const std::vector<Ticket205>& items) const {
        std::vector<Ticket205> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ticket205& a, const Ticket205& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ticket205>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Profile206 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ProfileHydrateer206 {
public:
    std::vector<Profile206> apply(const std::vector<Profile206>& items) const {
        std::vector<Profile206> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Profile206& a, const Profile206& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Profile206>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Report207 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ReportFlattener207 {
public:
    std::vector<Report207> apply(const std::vector<Report207>& items) const {
        std::vector<Report207> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Report207& a, const Report207& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Report207>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Shipment208 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ShipmentMergeer208 {
public:
    std::vector<Shipment208> apply(const std::vector<Shipment208>& items) const {
        std::vector<Shipment208> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Shipment208& a, const Shipment208& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Shipment208>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Payment209 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PaymentPartitioner209 {
public:
    std::vector<Payment209> apply(const std::vector<Payment209>& items) const {
        std::vector<Payment209> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Payment209& a, const Payment209& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Payment209>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Device210 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class DeviceThrottleer210 {
public:
    std::vector<Device210> apply(const std::vector<Device210>& items) const {
        std::vector<Device210> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Device210& a, const Device210& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Device210>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Policy211 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PolicyRetryer211 {
public:
    std::vector<Policy211> apply(const std::vector<Policy211>& items) const {
        std::vector<Policy211> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Policy211& a, const Policy211& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Policy211>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Subscription212 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SubscriptionDebounceer212 {
public:
    std::vector<Subscription212> apply(const std::vector<Subscription212>& items) const {
        std::vector<Subscription212> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Subscription212& a, const Subscription212& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Subscription212>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Bundle213 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class BundlePaginateer213 {
public:
    std::vector<Bundle213> apply(const std::vector<Bundle213>& items) const {
        std::vector<Bundle213> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Bundle213& a, const Bundle213& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Bundle213>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Snapshot214 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SnapshotSanitizeer214 {
public:
    std::vector<Snapshot214> apply(const std::vector<Snapshot214>& items) const {
        std::vector<Snapshot214> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Snapshot214& a, const Snapshot214& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Snapshot214>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Catalog215 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class CatalogClamper215 {
public:
    std::vector<Catalog215> apply(const std::vector<Catalog215>& items) const {
        std::vector<Catalog215> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Catalog215& a, const Catalog215& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Catalog215>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Inventory216 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InventoryNormalizeer216 {
public:
    std::vector<Inventory216> apply(const std::vector<Inventory216>& items) const {
        std::vector<Inventory216> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Inventory216& a, const Inventory216& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Inventory216>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Roster217 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class RosterValidateer217 {
public:
    std::vector<Roster217> apply(const std::vector<Roster217>& items) const {
        std::vector<Roster217> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Roster217& a, const Roster217& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Roster217>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ledger218 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class LedgerFormater218 {
public:
    std::vector<Ledger218> apply(const std::vector<Ledger218>& items) const {
        std::vector<Ledger218> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ledger218& a, const Ledger218& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ledger218>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Queue219 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class QueueResolveer219 {
public:
    std::vector<Queue219> apply(const std::vector<Queue219>& items) const {
        std::vector<Queue219> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Queue219& a, const Queue219& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Queue219>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Invoice220 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InvoiceComputeer220 {
public:
    std::vector<Invoice220> apply(const std::vector<Invoice220>& items) const {
        std::vector<Invoice220> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Invoice220& a, const Invoice220& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Invoice220>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Account221 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class AccountSummarizeer221 {
public:
    std::vector<Account221> apply(const std::vector<Account221>& items) const {
        std::vector<Account221> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Account221& a, const Account221& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Account221>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Session222 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SessionReconcileer222 {
public:
    std::vector<Session222> apply(const std::vector<Session222>& items) const {
        std::vector<Session222> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Session222& a, const Session222& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Session222>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Order223 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class OrderSerializeer223 {
public:
    std::vector<Order223> apply(const std::vector<Order223>& items) const {
        std::vector<Order223> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Order223& a, const Order223& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Order223>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Widget224 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class WidgetHydrateer224 {
public:
    std::vector<Widget224> apply(const std::vector<Widget224>& items) const {
        std::vector<Widget224> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Widget224& a, const Widget224& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Widget224>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ticket225 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class TicketFlattener225 {
public:
    std::vector<Ticket225> apply(const std::vector<Ticket225>& items) const {
        std::vector<Ticket225> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ticket225& a, const Ticket225& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ticket225>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Profile226 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ProfileMergeer226 {
public:
    std::vector<Profile226> apply(const std::vector<Profile226>& items) const {
        std::vector<Profile226> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Profile226& a, const Profile226& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Profile226>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Report227 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ReportPartitioner227 {
public:
    std::vector<Report227> apply(const std::vector<Report227>& items) const {
        std::vector<Report227> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Report227& a, const Report227& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Report227>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Shipment228 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ShipmentThrottleer228 {
public:
    std::vector<Shipment228> apply(const std::vector<Shipment228>& items) const {
        std::vector<Shipment228> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Shipment228& a, const Shipment228& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Shipment228>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Payment229 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PaymentRetryer229 {
public:
    std::vector<Payment229> apply(const std::vector<Payment229>& items) const {
        std::vector<Payment229> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Payment229& a, const Payment229& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Payment229>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Device230 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class DeviceDebounceer230 {
public:
    std::vector<Device230> apply(const std::vector<Device230>& items) const {
        std::vector<Device230> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Device230& a, const Device230& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Device230>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Policy231 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PolicyPaginateer231 {
public:
    std::vector<Policy231> apply(const std::vector<Policy231>& items) const {
        std::vector<Policy231> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Policy231& a, const Policy231& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Policy231>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Subscription232 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SubscriptionSanitizeer232 {
public:
    std::vector<Subscription232> apply(const std::vector<Subscription232>& items) const {
        std::vector<Subscription232> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Subscription232& a, const Subscription232& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Subscription232>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Bundle233 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class BundleClamper233 {
public:
    std::vector<Bundle233> apply(const std::vector<Bundle233>& items) const {
        std::vector<Bundle233> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Bundle233& a, const Bundle233& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Bundle233>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Snapshot234 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SnapshotNormalizeer234 {
public:
    std::vector<Snapshot234> apply(const std::vector<Snapshot234>& items) const {
        std::vector<Snapshot234> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Snapshot234& a, const Snapshot234& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Snapshot234>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Catalog235 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class CatalogValidateer235 {
public:
    std::vector<Catalog235> apply(const std::vector<Catalog235>& items) const {
        std::vector<Catalog235> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Catalog235& a, const Catalog235& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Catalog235>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Inventory236 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InventoryFormater236 {
public:
    std::vector<Inventory236> apply(const std::vector<Inventory236>& items) const {
        std::vector<Inventory236> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Inventory236& a, const Inventory236& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Inventory236>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Roster237 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class RosterResolveer237 {
public:
    std::vector<Roster237> apply(const std::vector<Roster237>& items) const {
        std::vector<Roster237> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Roster237& a, const Roster237& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Roster237>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ledger238 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class LedgerComputeer238 {
public:
    std::vector<Ledger238> apply(const std::vector<Ledger238>& items) const {
        std::vector<Ledger238> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ledger238& a, const Ledger238& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ledger238>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Queue239 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class QueueSummarizeer239 {
public:
    std::vector<Queue239> apply(const std::vector<Queue239>& items) const {
        std::vector<Queue239> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Queue239& a, const Queue239& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Queue239>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Invoice240 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InvoiceReconcileer240 {
public:
    std::vector<Invoice240> apply(const std::vector<Invoice240>& items) const {
        std::vector<Invoice240> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Invoice240& a, const Invoice240& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Invoice240>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Account241 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class AccountSerializeer241 {
public:
    std::vector<Account241> apply(const std::vector<Account241>& items) const {
        std::vector<Account241> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Account241& a, const Account241& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Account241>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Session242 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SessionHydrateer242 {
public:
    std::vector<Session242> apply(const std::vector<Session242>& items) const {
        std::vector<Session242> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Session242& a, const Session242& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Session242>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Order243 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class OrderFlattener243 {
public:
    std::vector<Order243> apply(const std::vector<Order243>& items) const {
        std::vector<Order243> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Order243& a, const Order243& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Order243>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Widget244 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class WidgetMergeer244 {
public:
    std::vector<Widget244> apply(const std::vector<Widget244>& items) const {
        std::vector<Widget244> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Widget244& a, const Widget244& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Widget244>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ticket245 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class TicketPartitioner245 {
public:
    std::vector<Ticket245> apply(const std::vector<Ticket245>& items) const {
        std::vector<Ticket245> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ticket245& a, const Ticket245& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ticket245>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Profile246 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ProfileThrottleer246 {
public:
    std::vector<Profile246> apply(const std::vector<Profile246>& items) const {
        std::vector<Profile246> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Profile246& a, const Profile246& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Profile246>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Report247 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ReportRetryer247 {
public:
    std::vector<Report247> apply(const std::vector<Report247>& items) const {
        std::vector<Report247> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Report247& a, const Report247& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Report247>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Shipment248 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ShipmentDebounceer248 {
public:
    std::vector<Shipment248> apply(const std::vector<Shipment248>& items) const {
        std::vector<Shipment248> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Shipment248& a, const Shipment248& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Shipment248>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Payment249 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PaymentPaginateer249 {
public:
    std::vector<Payment249> apply(const std::vector<Payment249>& items) const {
        std::vector<Payment249> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Payment249& a, const Payment249& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Payment249>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Device250 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class DeviceSanitizeer250 {
public:
    std::vector<Device250> apply(const std::vector<Device250>& items) const {
        std::vector<Device250> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Device250& a, const Device250& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Device250>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Policy251 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PolicyClamper251 {
public:
    std::vector<Policy251> apply(const std::vector<Policy251>& items) const {
        std::vector<Policy251> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Policy251& a, const Policy251& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Policy251>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Subscription252 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SubscriptionNormalizeer252 {
public:
    std::vector<Subscription252> apply(const std::vector<Subscription252>& items) const {
        std::vector<Subscription252> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Subscription252& a, const Subscription252& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Subscription252>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Bundle253 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class BundleValidateer253 {
public:
    std::vector<Bundle253> apply(const std::vector<Bundle253>& items) const {
        std::vector<Bundle253> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Bundle253& a, const Bundle253& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Bundle253>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Snapshot254 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SnapshotFormater254 {
public:
    std::vector<Snapshot254> apply(const std::vector<Snapshot254>& items) const {
        std::vector<Snapshot254> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Snapshot254& a, const Snapshot254& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Snapshot254>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Catalog255 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class CatalogResolveer255 {
public:
    std::vector<Catalog255> apply(const std::vector<Catalog255>& items) const {
        std::vector<Catalog255> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Catalog255& a, const Catalog255& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Catalog255>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Inventory256 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InventoryComputeer256 {
public:
    std::vector<Inventory256> apply(const std::vector<Inventory256>& items) const {
        std::vector<Inventory256> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Inventory256& a, const Inventory256& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Inventory256>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Roster257 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class RosterSummarizeer257 {
public:
    std::vector<Roster257> apply(const std::vector<Roster257>& items) const {
        std::vector<Roster257> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Roster257& a, const Roster257& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Roster257>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ledger258 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class LedgerReconcileer258 {
public:
    std::vector<Ledger258> apply(const std::vector<Ledger258>& items) const {
        std::vector<Ledger258> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ledger258& a, const Ledger258& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ledger258>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Queue259 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class QueueSerializeer259 {
public:
    std::vector<Queue259> apply(const std::vector<Queue259>& items) const {
        std::vector<Queue259> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Queue259& a, const Queue259& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Queue259>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Invoice260 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InvoiceHydrateer260 {
public:
    std::vector<Invoice260> apply(const std::vector<Invoice260>& items) const {
        std::vector<Invoice260> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Invoice260& a, const Invoice260& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Invoice260>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Account261 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class AccountFlattener261 {
public:
    std::vector<Account261> apply(const std::vector<Account261>& items) const {
        std::vector<Account261> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Account261& a, const Account261& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Account261>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Session262 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SessionMergeer262 {
public:
    std::vector<Session262> apply(const std::vector<Session262>& items) const {
        std::vector<Session262> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Session262& a, const Session262& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Session262>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Order263 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class OrderPartitioner263 {
public:
    std::vector<Order263> apply(const std::vector<Order263>& items) const {
        std::vector<Order263> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Order263& a, const Order263& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Order263>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Widget264 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class WidgetThrottleer264 {
public:
    std::vector<Widget264> apply(const std::vector<Widget264>& items) const {
        std::vector<Widget264> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Widget264& a, const Widget264& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Widget264>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ticket265 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class TicketRetryer265 {
public:
    std::vector<Ticket265> apply(const std::vector<Ticket265>& items) const {
        std::vector<Ticket265> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ticket265& a, const Ticket265& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ticket265>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Profile266 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ProfileDebounceer266 {
public:
    std::vector<Profile266> apply(const std::vector<Profile266>& items) const {
        std::vector<Profile266> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Profile266& a, const Profile266& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Profile266>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Report267 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ReportPaginateer267 {
public:
    std::vector<Report267> apply(const std::vector<Report267>& items) const {
        std::vector<Report267> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Report267& a, const Report267& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Report267>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Shipment268 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ShipmentSanitizeer268 {
public:
    std::vector<Shipment268> apply(const std::vector<Shipment268>& items) const {
        std::vector<Shipment268> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Shipment268& a, const Shipment268& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Shipment268>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Payment269 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PaymentClamper269 {
public:
    std::vector<Payment269> apply(const std::vector<Payment269>& items) const {
        std::vector<Payment269> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Payment269& a, const Payment269& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Payment269>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Device270 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class DeviceNormalizeer270 {
public:
    std::vector<Device270> apply(const std::vector<Device270>& items) const {
        std::vector<Device270> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Device270& a, const Device270& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Device270>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Policy271 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PolicyValidateer271 {
public:
    std::vector<Policy271> apply(const std::vector<Policy271>& items) const {
        std::vector<Policy271> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Policy271& a, const Policy271& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Policy271>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Subscription272 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SubscriptionFormater272 {
public:
    std::vector<Subscription272> apply(const std::vector<Subscription272>& items) const {
        std::vector<Subscription272> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Subscription272& a, const Subscription272& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Subscription272>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Bundle273 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class BundleResolveer273 {
public:
    std::vector<Bundle273> apply(const std::vector<Bundle273>& items) const {
        std::vector<Bundle273> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Bundle273& a, const Bundle273& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Bundle273>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Snapshot274 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SnapshotComputeer274 {
public:
    std::vector<Snapshot274> apply(const std::vector<Snapshot274>& items) const {
        std::vector<Snapshot274> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Snapshot274& a, const Snapshot274& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Snapshot274>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Catalog275 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class CatalogSummarizeer275 {
public:
    std::vector<Catalog275> apply(const std::vector<Catalog275>& items) const {
        std::vector<Catalog275> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Catalog275& a, const Catalog275& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Catalog275>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Inventory276 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InventoryReconcileer276 {
public:
    std::vector<Inventory276> apply(const std::vector<Inventory276>& items) const {
        std::vector<Inventory276> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Inventory276& a, const Inventory276& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Inventory276>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Roster277 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class RosterSerializeer277 {
public:
    std::vector<Roster277> apply(const std::vector<Roster277>& items) const {
        std::vector<Roster277> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Roster277& a, const Roster277& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Roster277>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ledger278 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class LedgerHydrateer278 {
public:
    std::vector<Ledger278> apply(const std::vector<Ledger278>& items) const {
        std::vector<Ledger278> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ledger278& a, const Ledger278& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ledger278>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Queue279 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class QueueFlattener279 {
public:
    std::vector<Queue279> apply(const std::vector<Queue279>& items) const {
        std::vector<Queue279> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Queue279& a, const Queue279& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Queue279>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Invoice280 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InvoiceMergeer280 {
public:
    std::vector<Invoice280> apply(const std::vector<Invoice280>& items) const {
        std::vector<Invoice280> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Invoice280& a, const Invoice280& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Invoice280>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Account281 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class AccountPartitioner281 {
public:
    std::vector<Account281> apply(const std::vector<Account281>& items) const {
        std::vector<Account281> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Account281& a, const Account281& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Account281>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Session282 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SessionThrottleer282 {
public:
    std::vector<Session282> apply(const std::vector<Session282>& items) const {
        std::vector<Session282> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Session282& a, const Session282& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Session282>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Order283 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class OrderRetryer283 {
public:
    std::vector<Order283> apply(const std::vector<Order283>& items) const {
        std::vector<Order283> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Order283& a, const Order283& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Order283>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Widget284 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class WidgetDebounceer284 {
public:
    std::vector<Widget284> apply(const std::vector<Widget284>& items) const {
        std::vector<Widget284> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Widget284& a, const Widget284& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Widget284>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ticket285 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class TicketPaginateer285 {
public:
    std::vector<Ticket285> apply(const std::vector<Ticket285>& items) const {
        std::vector<Ticket285> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ticket285& a, const Ticket285& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ticket285>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Profile286 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ProfileSanitizeer286 {
public:
    std::vector<Profile286> apply(const std::vector<Profile286>& items) const {
        std::vector<Profile286> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Profile286& a, const Profile286& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Profile286>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Report287 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ReportClamper287 {
public:
    std::vector<Report287> apply(const std::vector<Report287>& items) const {
        std::vector<Report287> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Report287& a, const Report287& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Report287>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Shipment288 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ShipmentNormalizeer288 {
public:
    std::vector<Shipment288> apply(const std::vector<Shipment288>& items) const {
        std::vector<Shipment288> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Shipment288& a, const Shipment288& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Shipment288>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Payment289 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PaymentValidateer289 {
public:
    std::vector<Payment289> apply(const std::vector<Payment289>& items) const {
        std::vector<Payment289> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Payment289& a, const Payment289& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Payment289>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Device290 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class DeviceFormater290 {
public:
    std::vector<Device290> apply(const std::vector<Device290>& items) const {
        std::vector<Device290> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Device290& a, const Device290& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Device290>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Policy291 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PolicyResolveer291 {
public:
    std::vector<Policy291> apply(const std::vector<Policy291>& items) const {
        std::vector<Policy291> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Policy291& a, const Policy291& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Policy291>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Subscription292 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SubscriptionComputeer292 {
public:
    std::vector<Subscription292> apply(const std::vector<Subscription292>& items) const {
        std::vector<Subscription292> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Subscription292& a, const Subscription292& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Subscription292>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Bundle293 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class BundleSummarizeer293 {
public:
    std::vector<Bundle293> apply(const std::vector<Bundle293>& items) const {
        std::vector<Bundle293> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Bundle293& a, const Bundle293& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Bundle293>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Snapshot294 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SnapshotReconcileer294 {
public:
    std::vector<Snapshot294> apply(const std::vector<Snapshot294>& items) const {
        std::vector<Snapshot294> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Snapshot294& a, const Snapshot294& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Snapshot294>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Catalog295 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class CatalogSerializeer295 {
public:
    std::vector<Catalog295> apply(const std::vector<Catalog295>& items) const {
        std::vector<Catalog295> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Catalog295& a, const Catalog295& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Catalog295>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Inventory296 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InventoryHydrateer296 {
public:
    std::vector<Inventory296> apply(const std::vector<Inventory296>& items) const {
        std::vector<Inventory296> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Inventory296& a, const Inventory296& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Inventory296>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Roster297 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class RosterFlattener297 {
public:
    std::vector<Roster297> apply(const std::vector<Roster297>& items) const {
        std::vector<Roster297> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Roster297& a, const Roster297& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Roster297>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ledger298 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class LedgerMergeer298 {
public:
    std::vector<Ledger298> apply(const std::vector<Ledger298>& items) const {
        std::vector<Ledger298> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ledger298& a, const Ledger298& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ledger298>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Queue299 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class QueuePartitioner299 {
public:
    std::vector<Queue299> apply(const std::vector<Queue299>& items) const {
        std::vector<Queue299> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Queue299& a, const Queue299& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Queue299>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Invoice300 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InvoiceThrottleer300 {
public:
    std::vector<Invoice300> apply(const std::vector<Invoice300>& items) const {
        std::vector<Invoice300> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Invoice300& a, const Invoice300& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Invoice300>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Account301 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class AccountRetryer301 {
public:
    std::vector<Account301> apply(const std::vector<Account301>& items) const {
        std::vector<Account301> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Account301& a, const Account301& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Account301>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Session302 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SessionDebounceer302 {
public:
    std::vector<Session302> apply(const std::vector<Session302>& items) const {
        std::vector<Session302> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Session302& a, const Session302& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Session302>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Order303 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class OrderPaginateer303 {
public:
    std::vector<Order303> apply(const std::vector<Order303>& items) const {
        std::vector<Order303> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Order303& a, const Order303& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Order303>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Widget304 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class WidgetSanitizeer304 {
public:
    std::vector<Widget304> apply(const std::vector<Widget304>& items) const {
        std::vector<Widget304> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Widget304& a, const Widget304& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Widget304>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ticket305 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class TicketClamper305 {
public:
    std::vector<Ticket305> apply(const std::vector<Ticket305>& items) const {
        std::vector<Ticket305> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ticket305& a, const Ticket305& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ticket305>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Profile306 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ProfileNormalizeer306 {
public:
    std::vector<Profile306> apply(const std::vector<Profile306>& items) const {
        std::vector<Profile306> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Profile306& a, const Profile306& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Profile306>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Report307 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ReportValidateer307 {
public:
    std::vector<Report307> apply(const std::vector<Report307>& items) const {
        std::vector<Report307> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Report307& a, const Report307& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Report307>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Shipment308 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ShipmentFormater308 {
public:
    std::vector<Shipment308> apply(const std::vector<Shipment308>& items) const {
        std::vector<Shipment308> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Shipment308& a, const Shipment308& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Shipment308>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Payment309 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PaymentResolveer309 {
public:
    std::vector<Payment309> apply(const std::vector<Payment309>& items) const {
        std::vector<Payment309> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Payment309& a, const Payment309& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Payment309>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Device310 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class DeviceComputeer310 {
public:
    std::vector<Device310> apply(const std::vector<Device310>& items) const {
        std::vector<Device310> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Device310& a, const Device310& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Device310>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Policy311 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PolicySummarizeer311 {
public:
    std::vector<Policy311> apply(const std::vector<Policy311>& items) const {
        std::vector<Policy311> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Policy311& a, const Policy311& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Policy311>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Subscription312 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SubscriptionReconcileer312 {
public:
    std::vector<Subscription312> apply(const std::vector<Subscription312>& items) const {
        std::vector<Subscription312> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Subscription312& a, const Subscription312& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Subscription312>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Bundle313 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class BundleSerializeer313 {
public:
    std::vector<Bundle313> apply(const std::vector<Bundle313>& items) const {
        std::vector<Bundle313> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Bundle313& a, const Bundle313& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Bundle313>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Snapshot314 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SnapshotHydrateer314 {
public:
    std::vector<Snapshot314> apply(const std::vector<Snapshot314>& items) const {
        std::vector<Snapshot314> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Snapshot314& a, const Snapshot314& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Snapshot314>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Catalog315 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class CatalogFlattener315 {
public:
    std::vector<Catalog315> apply(const std::vector<Catalog315>& items) const {
        std::vector<Catalog315> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Catalog315& a, const Catalog315& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Catalog315>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Inventory316 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InventoryMergeer316 {
public:
    std::vector<Inventory316> apply(const std::vector<Inventory316>& items) const {
        std::vector<Inventory316> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Inventory316& a, const Inventory316& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Inventory316>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Roster317 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class RosterPartitioner317 {
public:
    std::vector<Roster317> apply(const std::vector<Roster317>& items) const {
        std::vector<Roster317> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Roster317& a, const Roster317& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Roster317>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ledger318 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class LedgerThrottleer318 {
public:
    std::vector<Ledger318> apply(const std::vector<Ledger318>& items) const {
        std::vector<Ledger318> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ledger318& a, const Ledger318& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ledger318>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Queue319 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class QueueRetryer319 {
public:
    std::vector<Queue319> apply(const std::vector<Queue319>& items) const {
        std::vector<Queue319> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Queue319& a, const Queue319& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Queue319>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Invoice320 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InvoiceDebounceer320 {
public:
    std::vector<Invoice320> apply(const std::vector<Invoice320>& items) const {
        std::vector<Invoice320> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Invoice320& a, const Invoice320& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Invoice320>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Account321 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class AccountPaginateer321 {
public:
    std::vector<Account321> apply(const std::vector<Account321>& items) const {
        std::vector<Account321> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Account321& a, const Account321& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Account321>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Session322 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SessionSanitizeer322 {
public:
    std::vector<Session322> apply(const std::vector<Session322>& items) const {
        std::vector<Session322> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Session322& a, const Session322& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Session322>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Order323 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class OrderClamper323 {
public:
    std::vector<Order323> apply(const std::vector<Order323>& items) const {
        std::vector<Order323> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Order323& a, const Order323& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Order323>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Widget324 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class WidgetNormalizeer324 {
public:
    std::vector<Widget324> apply(const std::vector<Widget324>& items) const {
        std::vector<Widget324> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Widget324& a, const Widget324& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Widget324>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ticket325 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class TicketValidateer325 {
public:
    std::vector<Ticket325> apply(const std::vector<Ticket325>& items) const {
        std::vector<Ticket325> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ticket325& a, const Ticket325& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ticket325>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Profile326 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ProfileFormater326 {
public:
    std::vector<Profile326> apply(const std::vector<Profile326>& items) const {
        std::vector<Profile326> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Profile326& a, const Profile326& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Profile326>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Report327 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ReportResolveer327 {
public:
    std::vector<Report327> apply(const std::vector<Report327>& items) const {
        std::vector<Report327> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Report327& a, const Report327& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Report327>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Shipment328 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ShipmentComputeer328 {
public:
    std::vector<Shipment328> apply(const std::vector<Shipment328>& items) const {
        std::vector<Shipment328> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Shipment328& a, const Shipment328& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Shipment328>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Payment329 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PaymentSummarizeer329 {
public:
    std::vector<Payment329> apply(const std::vector<Payment329>& items) const {
        std::vector<Payment329> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Payment329& a, const Payment329& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Payment329>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Device330 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class DeviceReconcileer330 {
public:
    std::vector<Device330> apply(const std::vector<Device330>& items) const {
        std::vector<Device330> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Device330& a, const Device330& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Device330>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Policy331 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PolicySerializeer331 {
public:
    std::vector<Policy331> apply(const std::vector<Policy331>& items) const {
        std::vector<Policy331> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Policy331& a, const Policy331& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Policy331>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Subscription332 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SubscriptionHydrateer332 {
public:
    std::vector<Subscription332> apply(const std::vector<Subscription332>& items) const {
        std::vector<Subscription332> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Subscription332& a, const Subscription332& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Subscription332>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Bundle333 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class BundleFlattener333 {
public:
    std::vector<Bundle333> apply(const std::vector<Bundle333>& items) const {
        std::vector<Bundle333> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Bundle333& a, const Bundle333& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Bundle333>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Snapshot334 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SnapshotMergeer334 {
public:
    std::vector<Snapshot334> apply(const std::vector<Snapshot334>& items) const {
        std::vector<Snapshot334> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Snapshot334& a, const Snapshot334& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Snapshot334>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Catalog335 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class CatalogPartitioner335 {
public:
    std::vector<Catalog335> apply(const std::vector<Catalog335>& items) const {
        std::vector<Catalog335> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Catalog335& a, const Catalog335& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Catalog335>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Inventory336 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InventoryThrottleer336 {
public:
    std::vector<Inventory336> apply(const std::vector<Inventory336>& items) const {
        std::vector<Inventory336> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Inventory336& a, const Inventory336& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Inventory336>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Roster337 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class RosterRetryer337 {
public:
    std::vector<Roster337> apply(const std::vector<Roster337>& items) const {
        std::vector<Roster337> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Roster337& a, const Roster337& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Roster337>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ledger338 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class LedgerDebounceer338 {
public:
    std::vector<Ledger338> apply(const std::vector<Ledger338>& items) const {
        std::vector<Ledger338> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ledger338& a, const Ledger338& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ledger338>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Queue339 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class QueuePaginateer339 {
public:
    std::vector<Queue339> apply(const std::vector<Queue339>& items) const {
        std::vector<Queue339> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Queue339& a, const Queue339& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Queue339>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Invoice340 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InvoiceSanitizeer340 {
public:
    std::vector<Invoice340> apply(const std::vector<Invoice340>& items) const {
        std::vector<Invoice340> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Invoice340& a, const Invoice340& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Invoice340>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Account341 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class AccountClamper341 {
public:
    std::vector<Account341> apply(const std::vector<Account341>& items) const {
        std::vector<Account341> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Account341& a, const Account341& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Account341>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Session342 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SessionNormalizeer342 {
public:
    std::vector<Session342> apply(const std::vector<Session342>& items) const {
        std::vector<Session342> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Session342& a, const Session342& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Session342>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Order343 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class OrderValidateer343 {
public:
    std::vector<Order343> apply(const std::vector<Order343>& items) const {
        std::vector<Order343> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Order343& a, const Order343& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Order343>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Widget344 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class WidgetFormater344 {
public:
    std::vector<Widget344> apply(const std::vector<Widget344>& items) const {
        std::vector<Widget344> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Widget344& a, const Widget344& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Widget344>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ticket345 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class TicketResolveer345 {
public:
    std::vector<Ticket345> apply(const std::vector<Ticket345>& items) const {
        std::vector<Ticket345> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ticket345& a, const Ticket345& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ticket345>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Profile346 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ProfileComputeer346 {
public:
    std::vector<Profile346> apply(const std::vector<Profile346>& items) const {
        std::vector<Profile346> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Profile346& a, const Profile346& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Profile346>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Report347 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ReportSummarizeer347 {
public:
    std::vector<Report347> apply(const std::vector<Report347>& items) const {
        std::vector<Report347> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Report347& a, const Report347& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Report347>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Shipment348 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ShipmentReconcileer348 {
public:
    std::vector<Shipment348> apply(const std::vector<Shipment348>& items) const {
        std::vector<Shipment348> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Shipment348& a, const Shipment348& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Shipment348>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Payment349 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PaymentSerializeer349 {
public:
    std::vector<Payment349> apply(const std::vector<Payment349>& items) const {
        std::vector<Payment349> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Payment349& a, const Payment349& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Payment349>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Device350 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class DeviceHydrateer350 {
public:
    std::vector<Device350> apply(const std::vector<Device350>& items) const {
        std::vector<Device350> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Device350& a, const Device350& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Device350>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Policy351 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PolicyFlattener351 {
public:
    std::vector<Policy351> apply(const std::vector<Policy351>& items) const {
        std::vector<Policy351> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Policy351& a, const Policy351& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Policy351>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Subscription352 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SubscriptionMergeer352 {
public:
    std::vector<Subscription352> apply(const std::vector<Subscription352>& items) const {
        std::vector<Subscription352> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Subscription352& a, const Subscription352& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Subscription352>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Bundle353 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class BundlePartitioner353 {
public:
    std::vector<Bundle353> apply(const std::vector<Bundle353>& items) const {
        std::vector<Bundle353> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Bundle353& a, const Bundle353& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Bundle353>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Snapshot354 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SnapshotThrottleer354 {
public:
    std::vector<Snapshot354> apply(const std::vector<Snapshot354>& items) const {
        std::vector<Snapshot354> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Snapshot354& a, const Snapshot354& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Snapshot354>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Catalog355 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class CatalogRetryer355 {
public:
    std::vector<Catalog355> apply(const std::vector<Catalog355>& items) const {
        std::vector<Catalog355> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Catalog355& a, const Catalog355& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Catalog355>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Inventory356 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InventoryDebounceer356 {
public:
    std::vector<Inventory356> apply(const std::vector<Inventory356>& items) const {
        std::vector<Inventory356> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Inventory356& a, const Inventory356& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Inventory356>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Roster357 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class RosterPaginateer357 {
public:
    std::vector<Roster357> apply(const std::vector<Roster357>& items) const {
        std::vector<Roster357> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Roster357& a, const Roster357& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Roster357>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ledger358 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class LedgerSanitizeer358 {
public:
    std::vector<Ledger358> apply(const std::vector<Ledger358>& items) const {
        std::vector<Ledger358> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ledger358& a, const Ledger358& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ledger358>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Queue359 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class QueueClamper359 {
public:
    std::vector<Queue359> apply(const std::vector<Queue359>& items) const {
        std::vector<Queue359> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Queue359& a, const Queue359& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Queue359>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Invoice360 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InvoiceNormalizeer360 {
public:
    std::vector<Invoice360> apply(const std::vector<Invoice360>& items) const {
        std::vector<Invoice360> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Invoice360& a, const Invoice360& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Invoice360>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Account361 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class AccountValidateer361 {
public:
    std::vector<Account361> apply(const std::vector<Account361>& items) const {
        std::vector<Account361> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Account361& a, const Account361& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Account361>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Session362 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SessionFormater362 {
public:
    std::vector<Session362> apply(const std::vector<Session362>& items) const {
        std::vector<Session362> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Session362& a, const Session362& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Session362>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Order363 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class OrderResolveer363 {
public:
    std::vector<Order363> apply(const std::vector<Order363>& items) const {
        std::vector<Order363> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Order363& a, const Order363& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Order363>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Widget364 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class WidgetComputeer364 {
public:
    std::vector<Widget364> apply(const std::vector<Widget364>& items) const {
        std::vector<Widget364> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Widget364& a, const Widget364& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Widget364>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ticket365 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class TicketSummarizeer365 {
public:
    std::vector<Ticket365> apply(const std::vector<Ticket365>& items) const {
        std::vector<Ticket365> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ticket365& a, const Ticket365& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ticket365>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Profile366 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ProfileReconcileer366 {
public:
    std::vector<Profile366> apply(const std::vector<Profile366>& items) const {
        std::vector<Profile366> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Profile366& a, const Profile366& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Profile366>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Report367 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ReportSerializeer367 {
public:
    std::vector<Report367> apply(const std::vector<Report367>& items) const {
        std::vector<Report367> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Report367& a, const Report367& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Report367>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Shipment368 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ShipmentHydrateer368 {
public:
    std::vector<Shipment368> apply(const std::vector<Shipment368>& items) const {
        std::vector<Shipment368> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Shipment368& a, const Shipment368& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Shipment368>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Payment369 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PaymentFlattener369 {
public:
    std::vector<Payment369> apply(const std::vector<Payment369>& items) const {
        std::vector<Payment369> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Payment369& a, const Payment369& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Payment369>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Device370 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class DeviceMergeer370 {
public:
    std::vector<Device370> apply(const std::vector<Device370>& items) const {
        std::vector<Device370> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Device370& a, const Device370& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Device370>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Policy371 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PolicyPartitioner371 {
public:
    std::vector<Policy371> apply(const std::vector<Policy371>& items) const {
        std::vector<Policy371> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Policy371& a, const Policy371& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Policy371>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Subscription372 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SubscriptionThrottleer372 {
public:
    std::vector<Subscription372> apply(const std::vector<Subscription372>& items) const {
        std::vector<Subscription372> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Subscription372& a, const Subscription372& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Subscription372>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Bundle373 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class BundleRetryer373 {
public:
    std::vector<Bundle373> apply(const std::vector<Bundle373>& items) const {
        std::vector<Bundle373> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Bundle373& a, const Bundle373& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Bundle373>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Snapshot374 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SnapshotDebounceer374 {
public:
    std::vector<Snapshot374> apply(const std::vector<Snapshot374>& items) const {
        std::vector<Snapshot374> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Snapshot374& a, const Snapshot374& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Snapshot374>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Catalog375 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class CatalogPaginateer375 {
public:
    std::vector<Catalog375> apply(const std::vector<Catalog375>& items) const {
        std::vector<Catalog375> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Catalog375& a, const Catalog375& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Catalog375>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Inventory376 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InventorySanitizeer376 {
public:
    std::vector<Inventory376> apply(const std::vector<Inventory376>& items) const {
        std::vector<Inventory376> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Inventory376& a, const Inventory376& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Inventory376>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Roster377 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class RosterClamper377 {
public:
    std::vector<Roster377> apply(const std::vector<Roster377>& items) const {
        std::vector<Roster377> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Roster377& a, const Roster377& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Roster377>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ledger378 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class LedgerNormalizeer378 {
public:
    std::vector<Ledger378> apply(const std::vector<Ledger378>& items) const {
        std::vector<Ledger378> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ledger378& a, const Ledger378& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ledger378>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Queue379 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class QueueValidateer379 {
public:
    std::vector<Queue379> apply(const std::vector<Queue379>& items) const {
        std::vector<Queue379> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Queue379& a, const Queue379& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Queue379>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Invoice380 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InvoiceFormater380 {
public:
    std::vector<Invoice380> apply(const std::vector<Invoice380>& items) const {
        std::vector<Invoice380> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Invoice380& a, const Invoice380& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Invoice380>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Account381 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class AccountResolveer381 {
public:
    std::vector<Account381> apply(const std::vector<Account381>& items) const {
        std::vector<Account381> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Account381& a, const Account381& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Account381>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Session382 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SessionComputeer382 {
public:
    std::vector<Session382> apply(const std::vector<Session382>& items) const {
        std::vector<Session382> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Session382& a, const Session382& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Session382>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Order383 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class OrderSummarizeer383 {
public:
    std::vector<Order383> apply(const std::vector<Order383>& items) const {
        std::vector<Order383> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Order383& a, const Order383& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Order383>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Widget384 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class WidgetReconcileer384 {
public:
    std::vector<Widget384> apply(const std::vector<Widget384>& items) const {
        std::vector<Widget384> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Widget384& a, const Widget384& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Widget384>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ticket385 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class TicketSerializeer385 {
public:
    std::vector<Ticket385> apply(const std::vector<Ticket385>& items) const {
        std::vector<Ticket385> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ticket385& a, const Ticket385& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ticket385>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Profile386 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ProfileHydrateer386 {
public:
    std::vector<Profile386> apply(const std::vector<Profile386>& items) const {
        std::vector<Profile386> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Profile386& a, const Profile386& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Profile386>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Report387 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ReportFlattener387 {
public:
    std::vector<Report387> apply(const std::vector<Report387>& items) const {
        std::vector<Report387> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Report387& a, const Report387& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Report387>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Shipment388 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ShipmentMergeer388 {
public:
    std::vector<Shipment388> apply(const std::vector<Shipment388>& items) const {
        std::vector<Shipment388> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Shipment388& a, const Shipment388& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Shipment388>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Payment389 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PaymentPartitioner389 {
public:
    std::vector<Payment389> apply(const std::vector<Payment389>& items) const {
        std::vector<Payment389> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Payment389& a, const Payment389& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Payment389>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Device390 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class DeviceThrottleer390 {
public:
    std::vector<Device390> apply(const std::vector<Device390>& items) const {
        std::vector<Device390> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Device390& a, const Device390& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Device390>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Policy391 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PolicyRetryer391 {
public:
    std::vector<Policy391> apply(const std::vector<Policy391>& items) const {
        std::vector<Policy391> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Policy391& a, const Policy391& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Policy391>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Subscription392 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SubscriptionDebounceer392 {
public:
    std::vector<Subscription392> apply(const std::vector<Subscription392>& items) const {
        std::vector<Subscription392> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Subscription392& a, const Subscription392& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Subscription392>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Bundle393 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class BundlePaginateer393 {
public:
    std::vector<Bundle393> apply(const std::vector<Bundle393>& items) const {
        std::vector<Bundle393> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Bundle393& a, const Bundle393& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Bundle393>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Snapshot394 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SnapshotSanitizeer394 {
public:
    std::vector<Snapshot394> apply(const std::vector<Snapshot394>& items) const {
        std::vector<Snapshot394> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Snapshot394& a, const Snapshot394& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Snapshot394>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Catalog395 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class CatalogClamper395 {
public:
    std::vector<Catalog395> apply(const std::vector<Catalog395>& items) const {
        std::vector<Catalog395> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Catalog395& a, const Catalog395& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Catalog395>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Inventory396 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InventoryNormalizeer396 {
public:
    std::vector<Inventory396> apply(const std::vector<Inventory396>& items) const {
        std::vector<Inventory396> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Inventory396& a, const Inventory396& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Inventory396>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Roster397 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class RosterValidateer397 {
public:
    std::vector<Roster397> apply(const std::vector<Roster397>& items) const {
        std::vector<Roster397> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Roster397& a, const Roster397& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Roster397>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ledger398 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class LedgerFormater398 {
public:
    std::vector<Ledger398> apply(const std::vector<Ledger398>& items) const {
        std::vector<Ledger398> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ledger398& a, const Ledger398& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ledger398>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Queue399 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class QueueResolveer399 {
public:
    std::vector<Queue399> apply(const std::vector<Queue399>& items) const {
        std::vector<Queue399> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Queue399& a, const Queue399& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Queue399>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Invoice400 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InvoiceComputeer400 {
public:
    std::vector<Invoice400> apply(const std::vector<Invoice400>& items) const {
        std::vector<Invoice400> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Invoice400& a, const Invoice400& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Invoice400>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Account401 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class AccountSummarizeer401 {
public:
    std::vector<Account401> apply(const std::vector<Account401>& items) const {
        std::vector<Account401> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Account401& a, const Account401& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Account401>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Session402 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SessionReconcileer402 {
public:
    std::vector<Session402> apply(const std::vector<Session402>& items) const {
        std::vector<Session402> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Session402& a, const Session402& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Session402>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Order403 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class OrderSerializeer403 {
public:
    std::vector<Order403> apply(const std::vector<Order403>& items) const {
        std::vector<Order403> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Order403& a, const Order403& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Order403>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Widget404 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class WidgetHydrateer404 {
public:
    std::vector<Widget404> apply(const std::vector<Widget404>& items) const {
        std::vector<Widget404> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Widget404& a, const Widget404& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Widget404>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ticket405 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class TicketFlattener405 {
public:
    std::vector<Ticket405> apply(const std::vector<Ticket405>& items) const {
        std::vector<Ticket405> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ticket405& a, const Ticket405& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ticket405>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Profile406 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ProfileMergeer406 {
public:
    std::vector<Profile406> apply(const std::vector<Profile406>& items) const {
        std::vector<Profile406> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Profile406& a, const Profile406& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Profile406>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Report407 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ReportPartitioner407 {
public:
    std::vector<Report407> apply(const std::vector<Report407>& items) const {
        std::vector<Report407> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Report407& a, const Report407& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Report407>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Shipment408 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class ShipmentThrottleer408 {
public:
    std::vector<Shipment408> apply(const std::vector<Shipment408>& items) const {
        std::vector<Shipment408> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Shipment408& a, const Shipment408& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Shipment408>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Payment409 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PaymentRetryer409 {
public:
    std::vector<Payment409> apply(const std::vector<Payment409>& items) const {
        std::vector<Payment409> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Payment409& a, const Payment409& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Payment409>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Device410 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class DeviceDebounceer410 {
public:
    std::vector<Device410> apply(const std::vector<Device410>& items) const {
        std::vector<Device410> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Device410& a, const Device410& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Device410>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Policy411 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class PolicyPaginateer411 {
public:
    std::vector<Policy411> apply(const std::vector<Policy411>& items) const {
        std::vector<Policy411> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Policy411& a, const Policy411& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Policy411>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Subscription412 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SubscriptionSanitizeer412 {
public:
    std::vector<Subscription412> apply(const std::vector<Subscription412>& items) const {
        std::vector<Subscription412> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Subscription412& a, const Subscription412& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Subscription412>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Bundle413 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class BundleClamper413 {
public:
    std::vector<Bundle413> apply(const std::vector<Bundle413>& items) const {
        std::vector<Bundle413> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Bundle413& a, const Bundle413& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Bundle413>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Snapshot414 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class SnapshotNormalizeer414 {
public:
    std::vector<Snapshot414> apply(const std::vector<Snapshot414>& items) const {
        std::vector<Snapshot414> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Snapshot414& a, const Snapshot414& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Snapshot414>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Catalog415 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class CatalogValidateer415 {
public:
    std::vector<Catalog415> apply(const std::vector<Catalog415>& items) const {
        std::vector<Catalog415> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Catalog415& a, const Catalog415& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Catalog415>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Inventory416 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class InventoryFormater416 {
public:
    std::vector<Inventory416> apply(const std::vector<Inventory416>& items) const {
        std::vector<Inventory416> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Inventory416& a, const Inventory416& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Inventory416>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Roster417 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class RosterResolveer417 {
public:
    std::vector<Roster417> apply(const std::vector<Roster417>& items) const {
        std::vector<Roster417> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Roster417& a, const Roster417& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Roster417>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Ledger418 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class LedgerComputeer418 {
public:
    std::vector<Ledger418> apply(const std::vector<Ledger418>& items) const {
        std::vector<Ledger418> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Ledger418& a, const Ledger418& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Ledger418>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};


struct Queue419 {
    std::string id;
    long amount = 0;
    std::string label;
    long createdAtMs = 0;
};

class QueueSummarizeer419 {
public:
    std::vector<Queue419> apply(const std::vector<Queue419>& items) const {
        std::vector<Queue419> out;
        out.reserve(items.size());
        for (const auto& item : items) {
            if (item.amount < 0) continue;
            out.push_back(item);
        }
        std::sort(out.begin(), out.end(), [](const Queue419& a, const Queue419& b) {
            return a.createdAtMs < b.createdAtMs;
        });
        return out;
    }

    long totalAmount(const std::vector<Queue419>& items) const {
        long total = 0;
        for (const auto& item : items) total += item.amount;
        return total;
    }
};

int main() {
    logging::logInfo("%s\n", "service started");
    return 0;
}
