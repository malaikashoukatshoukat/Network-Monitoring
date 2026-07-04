#include <iostream>
#include <fstream>
#include <sstream>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <algorithm>
#include <iomanip>
#include <string>
#include <ctime>
#include <cstdlib>
#include <limits>

using namespace std;

// =================================================================
// LOG CLASS
// =================================================================
class Log
{
private:
    string timestamp;
    string sourceIP;
    string destinationIP;
    string eventType;
    int statusCode;
    string message;

public:
    Log()
    {
        timestamp = "";
        sourceIP = "";
        destinationIP = "";
        eventType = "";
        statusCode = 0;
        message = "";
    }

    Log(string timestamp,
        string sourceIP,
        string destinationIP,
        string eventType,
        int statusCode,
        string message)
    {
        this->timestamp = timestamp;
        this->sourceIP = sourceIP;
        this->destinationIP = destinationIP;
        this->eventType = eventType;
        this->statusCode = statusCode;
        this->message = message;
    }

    // getters (needed so LogManager can read private fields for stats/search)
    string getTimestamp() const { return timestamp; }
    string getSourceIP() const { return sourceIP; }
    string getDestinationIP() const { return destinationIP; }
    string getEventType() const { return eventType; }
    int getStatusCode() const { return statusCode; }
    string getMessage() const { return message; }
    bool isError() const { return statusCode >= 400; }

    void display() const
    {
        cout << "\nTimestamp      : " << timestamp << endl;
        cout << "Source IP      : " << sourceIP << endl;
        cout << "Destination IP : " << destinationIP << endl;
        cout << "Event Type     : " << eventType << endl;
        cout << "Status Code    : " << statusCode << endl;
        cout << "Message        : " << message << endl;
    }
};

// =================================================================
// ALERT CLASS
// =================================================================
class Alert
{
public:
    int alertID;
    string alertType;     // e.g. EXCESSIVE_REQUESTS, FAILED_LOGIN, TRAFFIC_SPIKE, BLOCKED_IP, CUSTOM
    string severity;      // LOW, MEDIUM, HIGH, CRITICAL
    string description;
    string timestamp;     // when detected
    string sourceIP;

    Alert() : alertID(0), statusPlaceholder(0) {}
    Alert(int id, string type, string sev, string desc, string ts, string ip)
    {
        alertID = id;
        alertType = type;
        severity = sev;
        description = desc;
        timestamp = ts;
        sourceIP = ip;
        statusPlaceholder = 0;
    }

    void display() const
    {
        cout << "[" << alertID << "] " << severity << " | " << alertType << endl;
        cout << "     " << description << endl;
        if (!sourceIP.empty())
            cout << "     Source IP : " << sourceIP << endl;
        cout << "     Detected  : " << timestamp << endl;
    }

private:
    int statusPlaceholder; // unused, kept for future extension
};

// Severity rank used only for sorting alerts (higher = more severe)
int severityRank(const string &sev)
{
    if (sev == "CRITICAL") return 4;
    if (sev == "HIGH") return 3;
    if (sev == "MEDIUM") return 2;
    return 1; // LOW
}

// =================================================================
// SMALL HELPER FUNCTIONS
// =================================================================
string trimStr(const string &s)
{
    size_t start = 0, end = s.size();
    while (start < end && isspace((unsigned char)s[start])) start++;
    while (end > start && isspace((unsigned char)s[end - 1])) end--;
    return s.substr(start, end - start);
}

string toUpperStr(const string &s)
{
    string out = s;
    for (auto &c : out) c = toupper((unsigned char)c);
    return out;
}

string currentTimestamp()
{
    time_t t = time(nullptr);
    tm *lt = localtime(&t);
    char buf[32];
    strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", lt);
    return string(buf);
}

// Extracts "HH" hour from a timestamp like "2026-07-03 10:15:23".
// Returns -1 if the string is too short / not in this format.
int extractHour(const string &ts)
{
    if (ts.size() < 13) return -1;
    string hourPart = ts.substr(11, 2);
    for (char c : hourPart) if (!isdigit((unsigned char)c)) return -1;
    return atoi(hourPart.c_str());
}

// "YYYY-MM-DD HH" bucket used for spike detection
string hourBucket(const string &ts)
{
    if (ts.size() < 13) return "";
    return ts.substr(0, 13);
}

// Basic IPv4 sanity check without regex (4 dot-separated 0-255 numbers)
bool looksLikeIP(const string &ip)
{
    stringstream ss(ip);
    string part;
    int count = 0;
    while (getline(ss, part, '.'))
    {
        count++;
        if (part.empty() || part.size() > 3) return false;
        for (char c : part) if (!isdigit((unsigned char)c)) return false;
        int val = atoi(part.c_str());
        if (val < 0 || val > 255) return false;
    }
    return count == 4;
}

// =================================================================
// CUSTOM RULE (user-defined rule-based alert)
// =================================================================
struct CustomRule
{
    string name;
    string eventType;   // empty = match any event type
    int minStatusCode;  // -1 = ignore status code
    int threshold;      // number of matching occurrences per IP to trigger
    string severity;    // LOW / MEDIUM / HIGH / CRITICAL
};

// =================================================================
// LOG MANAGER  (loading, parsing, stats, threats, search, reports)
// =================================================================
class LogManager
{
private:
    vector<Log> logs;
    vector<Alert> alerts;
    unordered_set<string> blockedIPs;
    vector<CustomRule> customRules;
    int nextAlertID;

    // processing statistics
    long totalLines;
    long validRecords;
    long invalidRecords;
    vector<string> invalidSamples;

    // configurable thresholds
    long excessiveRequestThreshold;
    long failedLoginThreshold;
    double spikeMultiplier;
    long minSpikeBaseline;

public:
    LogManager()
    {
        nextAlertID = 1;
        totalLines = 0;
        validRecords = 0;
        invalidRecords = 0;
        excessiveRequestThreshold = 100;
        failedLoginThreshold = 5;
        spikeMultiplier = 3.0;
        minSpikeBaseline = 10;
    }

    // ---------------- Log loading / parsing ----------------
    // Expected CSV line: timestamp,sourceIP,destinationIP,eventType,statusCode,message
    bool loadLogs(const string &filename)
    {
        ifstream fin(filename);
        if (!fin)
        {
            cout << "Error opening file: " << filename << endl;
            return false;
        }

        logs.clear();
        invalidSamples.clear();
        totalLines = 0;
        validRecords = 0;
        invalidRecords = 0;

        string line;
        while (getline(fin, line))
        {
            totalLines++;
            string trimmed = trimStr(line);
            if (trimmed.empty()) continue; // blank lines are not counted as invalid

            stringstream ss(trimmed);
            string timestamp, sourceIP, destinationIP, eventType, statusStr, message;

            bool ok = true;
            if (!getline(ss, timestamp, ',')) ok = false;
            if (ok && !getline(ss, sourceIP, ',')) ok = false;
            if (ok && !getline(ss, destinationIP, ',')) ok = false;
            if (ok && !getline(ss, eventType, ',')) ok = false;
            if (ok && !getline(ss, statusStr, ',')) ok = false;
            getline(ss, message); // message may legitimately be empty/last field

            int statusCode = -1;
            if (ok)
            {
                statusStr = trimStr(statusStr);
                bool numeric = !statusStr.empty();
                for (char c : statusStr) if (!isdigit((unsigned char)c)) numeric = false;
                if (!numeric) ok = false;
                else statusCode = atoi(statusStr.c_str());
            }

            // reject corrupted / invalid records
            if (!ok || !looksLikeIP(trimStr(sourceIP)) || !looksLikeIP(trimStr(destinationIP)) ||
                statusCode < 100 || statusCode > 599)
            {
                invalidRecords++;
                if (invalidSamples.size() < 20)
                    invalidSamples.push_back("Line " + to_string(totalLines) + ": " + trimmed);
                continue;
            }

            logs.push_back(Log(trimStr(timestamp), trimStr(sourceIP), trimStr(destinationIP),
                                trimStr(eventType), statusCode, trimStr(message)));
            validRecords++;
        }

        fin.close();
        return true;
    }

    bool loadBlockedIPs(const string &filename)
    {
        ifstream fin(filename);
        if (!fin) return false;
        string line;
        while (getline(fin, line))
        {
            string ip = trimStr(line);
            if (!ip.empty() && ip[0] != '#') blockedIPs.insert(ip);
        }
        return true;
    }

    void addCustomRule(const CustomRule &rule)
    {
        customRules.push_back(rule);
    }

    void setThresholds(long excessiveReq, long failedLogin, double spikeMult, long spikeBaseline)
    {
        excessiveRequestThreshold = excessiveReq;
        failedLoginThreshold = failedLogin;
        spikeMultiplier = spikeMult;
        minSpikeBaseline = spikeBaseline;
    }

    // ---------------- Statistics ----------------
    void printStatistics(int topN = 10) const
    {
        if (logs.empty())
        {
            cout << "No logs loaded.\n";
            return;
        }

        unordered_map<string, long> sourceCount;
        unordered_set<string> uniqueSrc, uniqueDst;
        unordered_map<string, long> eventFreq;
        unordered_map<int, long> statusFreq;
        unordered_map<int, long> hourFreq;
        long errorCount = 0;

        for (const auto &log : logs)
        {
            sourceCount[log.getSourceIP()]++;
            uniqueSrc.insert(log.getSourceIP());
            uniqueDst.insert(log.getDestinationIP());
            eventFreq[log.getEventType()]++;
            statusFreq[log.getStatusCode()]++;
            if (log.isError()) errorCount++;

            int hr = extractHour(log.getTimestamp());
            if (hr >= 0) hourFreq[hr]++;
        }

        int peakHour = -1;
        long peakCount = 0;
        for (const auto &p : hourFreq)
        {
            if (p.second > peakCount) { peakCount = p.second; peakHour = p.first; }
        }

        cout << "\n================= ACTIVITY STATISTICS =================\n";
        cout << "Total Requests         : " << logs.size() << endl;
        cout << "Unique Source IPs      : " << uniqueSrc.size() << endl;
        cout << "Unique Destination IPs : " << uniqueDst.size() << endl;
        cout << "Error Count (>=400)    : " << errorCount << endl;
        cout << fixed << setprecision(2);
        cout << "Error Rate             : " << (100.0 * errorCount / logs.size()) << "%\n";
        if (peakHour >= 0)
            cout << "Peak Activity Hour     : " << peakHour << ":00 (" << peakCount << " events)\n";

        cout << "\nEvent Type Frequency:\n";
        for (const auto &p : eventFreq)
            cout << "  " << left << setw(14) << p.first << ": " << p.second << endl;

        cout << "\nStatus Code Frequency:\n";
        for (const auto &p : statusFreq)
            cout << "  " << p.first << " : " << p.second << endl;

        // Top N most active IPs
        vector<pair<string, long>> ranked(sourceCount.begin(), sourceCount.end());
        sort(ranked.begin(), ranked.end(), [](const pair<string,long>&a, const pair<string,long>&b){
            return a.second > b.second;
        });
        if ((int)ranked.size() > topN) ranked.resize(topN);

        cout << "\nTop Active IPs:\n";
        int rank = 1;
        for (const auto &p : ranked)
            cout << "  #" << rank++ << " " << left << setw(16) << p.first << p.second << " requests\n";
    }

    // ---------------- Threat detection ----------------
    void detectThreats()
    {
        alerts.clear();
        nextAlertID = 1;

        // Rule 1: excessive requests from a single IP
        unordered_map<string, long> reqCount;
        for (const auto &log : logs) reqCount[log.getSourceIP()]++;
        for (const auto &p : reqCount)
        {
            if (p.second >= excessiveRequestThreshold)
            {
                string sev = (p.second >= excessiveRequestThreshold * 3) ? "CRITICAL" : "HIGH";
                string desc = "IP " + p.first + " made " + to_string(p.second) +
                              " requests, exceeding threshold of " + to_string(excessiveRequestThreshold) + ".";
                alerts.push_back(Alert(nextAlertID++, "EXCESSIVE_REQUESTS", sev, desc, currentTimestamp(), p.first));
            }
        }

        // Rule 2: repeated failed login attempts
        unordered_map<string, long> failedLogin;
        for (const auto &log : logs)
        {
            if (toUpperStr(log.getEventType()) == "LOGIN" &&
                (log.getStatusCode() == 401 || log.getStatusCode() == 403))
            {
                failedLogin[log.getSourceIP()]++;
            }
        }
        for (const auto &p : failedLogin)
        {
            if (p.second >= failedLoginThreshold)
            {
                string sev = (p.second >= failedLoginThreshold * 2) ? "CRITICAL" : "HIGH";
                string desc = "IP " + p.first + " had " + to_string(p.second) +
                              " failed login attempts (threshold " + to_string(failedLoginThreshold) +
                              "). Possible brute-force activity.";
                alerts.push_back(Alert(nextAlertID++, "FAILED_LOGIN", sev, desc, currentTimestamp(), p.first));
            }
        }

        // Rule 3: unusual traffic spikes (per-hour bucket vs overall average)
        unordered_map<string, long> bucketCount;
        for (const auto &log : logs)
        {
            string b = hourBucket(log.getTimestamp());
            if (!b.empty()) bucketCount[b]++;
        }
        if (!bucketCount.empty())
        {
            double sum = 0;
            for (const auto &p : bucketCount) sum += p.second;
            double avg = sum / bucketCount.size();
            if (avg >= minSpikeBaseline)
            {
                for (const auto &p : bucketCount)
                {
                    if (p.second >= avg * spikeMultiplier)
                    {
                        string desc = "Traffic spike in window [" + p.first + ":00] with " +
                                      to_string(p.second) + " events (avg " + to_string((long)avg) +
                                      ", threshold x" + to_string(spikeMultiplier) + ").";
                        alerts.push_back(Alert(nextAlertID++, "TRAFFIC_SPIKE", "MEDIUM", desc, currentTimestamp(), ""));
                    }
                }
            }
        }

        // Rule 4: access attempts from blocked IPs
        if (!blockedIPs.empty())
        {
            unordered_map<string, long> blockedHits;
            for (const auto &log : logs)
                if (blockedIPs.count(log.getSourceIP())) blockedHits[log.getSourceIP()]++;

            for (const auto &p : blockedHits)
            {
                string desc = "Blocked IP " + p.first + " attempted access " + to_string(p.second) + " time(s).";
                alerts.push_back(Alert(nextAlertID++, "BLOCKED_IP", "CRITICAL", desc, currentTimestamp(), p.first));
            }
        }

        // Rule 5: custom rule-based alerts
        for (const auto &rule : customRules)
        {
            unordered_map<string, long> matchCount;
            for (const auto &log : logs)
            {
                bool eventOk = rule.eventType.empty() || toUpperStr(log.getEventType()) == toUpperStr(rule.eventType);
                bool statusOk = rule.minStatusCode < 0 || log.getStatusCode() >= rule.minStatusCode;
                if (eventOk && statusOk) matchCount[log.getSourceIP()]++;
            }
            for (const auto &p : matchCount)
            {
                if (p.second >= rule.threshold)
                {
                    string desc = "Custom rule '" + rule.name + "' matched " + to_string(p.second) +
                                  " time(s) for IP " + p.first + " (threshold " + to_string(rule.threshold) + ").";
                    alerts.push_back(Alert(nextAlertID++, "CUSTOM:" + rule.name, rule.severity, desc, currentTimestamp(), p.first));
                }
            }
        }

        // sort by severity, most severe first
        sort(alerts.begin(), alerts.end(), [](const Alert &a, const Alert &b) {
            return severityRank(a.severity) > severityRank(b.severity);
        });
    }

    const vector<Alert>& getAlerts() const { return alerts; }

    void printAlerts() const
    {
        if (alerts.empty())
        {
            cout << "No alerts triggered.\n";
            return;
        }
        cout << "\n================= SECURITY ALERTS (" << alerts.size() << ") =================\n";
        for (const auto &a : alerts)
        {
            a.display();
            cout << endl;
        }
    }

    // ---------------- Search & filtering ----------------
    vector<Log> searchByIP(const string &ip) const
    {
        vector<Log> result;
        for (const auto &log : logs)
            if (log.getSourceIP() == ip || log.getDestinationIP() == ip) result.push_back(log);
        return result;
    }

    // simple string range comparison works because timestamps are in
    // "YYYY-MM-DD HH:MM:SS" (lexicographic order == chronological order)
    vector<Log> searchByDateRange(const string &start, const string &end) const
    {
        vector<Log> result;
        for (const auto &log : logs)
        {
            const string &ts = log.getTimestamp();
            if (!start.empty() && ts < start) continue;
            if (!end.empty() && ts > end) continue;
            result.push_back(log);
        }
        return result;
    }

    vector<Log> searchByEventType(const string &eventType) const
    {
        vector<Log> result;
        string target = toUpperStr(eventType);
        for (const auto &log : logs)
            if (toUpperStr(log.getEventType()) == target) result.push_back(log);
        return result;
    }

    vector<Log> filterErrors() const
    {
        vector<Log> result;
        for (const auto &log : logs)
            if (log.isError()) result.push_back(log);
        return result;
    }

    vector<Log> filterSuspicious() const
    {
        unordered_set<string> flagged;
        for (const auto &a : alerts)
            if (!a.sourceIP.empty()) flagged.insert(a.sourceIP);

        vector<Log> result;
        for (const auto &log : logs)
            if (flagged.count(log.getSourceIP())) result.push_back(log);
        return result;
    }

    static void printLogs(const vector<Log> &list, size_t limit = 50)
    {
        size_t shown = 0;
        for (const auto &log : list)
        {
            if (shown >= limit)
            {
                cout << "... (" << list.size() - shown << " more not shown)\n";
                break;
            }
            log.display();
            shown++;
        }
        cout << "\nTotal matched: " << list.size() << endl;
    }

    // ---------------- Reporting ----------------
    bool generateReport(const string &filename, const string &sourceFile) const
    {
        ofstream out(filename);
        if (!out) return false;

        unordered_map<string, long> sourceCount;
        unordered_set<string> uniqueSrc, uniqueDst;
        unordered_map<string, long> eventFreq;
        unordered_map<int, long> statusFreq;
        long errorCount = 0;

        for (const auto &log : logs)
        {
            sourceCount[log.getSourceIP()]++;
            uniqueSrc.insert(log.getSourceIP());
            uniqueDst.insert(log.getDestinationIP());
            eventFreq[log.getEventType()]++;
            statusFreq[log.getStatusCode()]++;
            if (log.isError()) errorCount++;
        }

        vector<pair<string, long>> ranked(sourceCount.begin(), sourceCount.end());
        sort(ranked.begin(), ranked.end(), [](const pair<string,long>&a, const pair<string,long>&b){
            return a.second > b.second;
        });
        if (ranked.size() > 10) ranked.resize(10);

        out << "================================================================\n";
        out << "   NETWORK MONITORING & LOG ANALYSIS REPORT\n";
        out << "================================================================\n";
        out << "Generated       : " << currentTimestamp() << "\n";
        out << "Source Log File : " << sourceFile << "\n\n";

        out << "---------------------------------------------------------------\n";
        out << "1. PROCESSING STATISTICS\n";
        out << "---------------------------------------------------------------\n";
        out << "Total lines read     : " << totalLines << "\n";
        out << "Valid records parsed : " << validRecords << "\n";
        out << "Invalid/corrupted    : " << invalidRecords << "\n\n";

        out << "---------------------------------------------------------------\n";
        out << "2. ACTIVITY SUMMARY\n";
        out << "---------------------------------------------------------------\n";
        out << "Total Requests        : " << logs.size() << "\n";
        out << "Unique Source IPs     : " << uniqueSrc.size() << "\n";
        out << "Unique Destination IPs: " << uniqueDst.size() << "\n";
        out << "Error Count (>=400)   : " << errorCount << "\n";
        if (!logs.empty())
            out << "Error Rate            : " << fixed << setprecision(2)
                << (100.0 * errorCount / logs.size()) << "%\n";
        out << "\nEvent Type Frequency:\n";
        for (const auto &p : eventFreq)
            out << "  " << left << setw(14) << p.first << ": " << p.second << "\n";

        out << "\n---------------------------------------------------------------\n";
        out << "3. TOP ACTIVE SOURCES\n";
        out << "---------------------------------------------------------------\n";
        int rank = 1;
        for (const auto &p : ranked)
            out << "  #" << rank++ << "  " << left << setw(16) << p.first << " " << p.second << " requests\n";

        out << "\n---------------------------------------------------------------\n";
        out << "4. SECURITY ALERTS (" << alerts.size() << " total)\n";
        out << "---------------------------------------------------------------\n";
        if (alerts.empty())
            out << "  No alerts triggered.\n";
        else
        {
            for (const auto &a : alerts)
            {
                out << "  [" << a.alertID << "] " << a.severity << " | " << a.alertType << "\n";
                out << "        " << a.description << "\n";
                if (!a.sourceIP.empty()) out << "        Source IP: " << a.sourceIP << "\n";
                out << "        Detected: " << a.timestamp << "\n\n";
            }
        }

        out << "---------------------------------------------------------------\n";
        out << "5. ERROR ANALYSIS (status code breakdown)\n";
        out << "---------------------------------------------------------------\n";
        for (const auto &p : statusFreq)
            out << "  " << p.first << " : " << p.second << "\n";

        out << "\n---------------------------------------------------------------\n";
        out << "6. RECOMMENDATIONS\n";
        out << "---------------------------------------------------------------\n";
        long critical = 0, high = 0;
        for (const auto &a : alerts)
        {
            if (a.severity == "CRITICAL") critical++;
            else if (a.severity == "HIGH") high++;
        }
        if (critical > 0)
            out << "  - Immediately review " << critical << " CRITICAL alert(s); consider blocking offending IP(s).\n";
        if (high > 0)
            out << "  - Investigate " << high << " HIGH severity alert(s) for brute-force/abuse patterns.\n";
        if (!logs.empty() && (100.0 * errorCount / logs.size()) > 10.0)
            out << "  - Error rate exceeds 10%; review backend/service health.\n";
        if (!ranked.empty())
            out << "  - Consider rate-limiting top active IP (" << ranked.front().first << ") if unexpected.\n";
        if (critical == 0 && high == 0)
            out << "  - No significant issues detected. Continue routine monitoring.\n";

        out << "\n================================================================\n";
        out << "END OF REPORT\n";
        out << "================================================================\n";

        return true;
    }

    bool exportLogsCSV(const string &filename, const vector<Log> &list) const
    {
        ofstream out(filename);
        if (!out) return false;
        out << "timestamp,source_ip,dest_ip,event_type,status_code,message\n";
        for (const auto &log : list)
        {
            string msg = log.getMessage();
            string escaped;
            for (char c : msg) { if (c == '"') escaped += "\"\""; else escaped += c; }
            out << log.getTimestamp() << "," << log.getSourceIP() << "," << log.getDestinationIP() << ","
                << log.getEventType() << "," << log.getStatusCode() << ",\"" << escaped << "\"\n";
        }
        return true;
    }

    bool exportAlertsCSV(const string &filename) const
    {
        ofstream out(filename);
        if (!out) return false;
        out << "alert_id,alert_type,severity,source_ip,timestamp,description\n";
        for (const auto &a : alerts)
        {
            string escaped;
            for (char c : a.description) { if (c == '"') escaped += "\"\""; else escaped += c; }
            out << a.alertID << "," << a.alertType << "," << a.severity << ","
                << a.sourceIP << "," << a.timestamp << ",\"" << escaped << "\"\n";
        }
        return true;
    }

    void printProcessingStats() const
    {
        cout << "Total lines read     : " << totalLines << endl;
        cout << "Valid records parsed : " << validRecords << endl;
        cout << "Invalid/corrupted    : " << invalidRecords << endl;
        if (invalidRecords > 0)
        {
            cout << "Sample invalid lines:\n";
            for (const auto &s : invalidSamples) cout << "  " << s << endl;
        }
    }

    bool hasLogs() const { return !logs.empty(); }
    size_t logCount() const { return logs.size(); }
};

// =================================================================
// CLI HELPERS
// =================================================================
int promptInt(const string &prompt)
{
    cout << prompt;
    int val;
    while (!(cin >> val))
    {
        cin.clear();
        cin.ignore(numeric_limits<streamsize>::max(), '\n');
        cout << "Invalid input, try again: ";
    }
    cin.ignore(numeric_limits<streamsize>::max(), '\n');
    return val;
}

string promptLine(const string &prompt)
{
    cout << prompt;
    string line;
    getline(cin, line);
    return trimStr(line);
}

void printMenu()
{
    cout << "\n============== NETWORK MONITORING & LOG ANALYSIS SYSTEM ==============\n";
    cout << "1. Load log file (CSV: timestamp,sourceIP,destIP,eventType,status,message)\n";
    cout << "2. View activity statistics\n";
    cout << "3. Run threat detection / view alerts\n";
    cout << "4. Search / filter activity\n";
    cout << "5. Export report / CSV\n";
    cout << "6. Load blocked IP list\n";
    cout << "7. Add custom alert rule\n";
    cout << "8. Configure detection thresholds\n";
    cout << "0. Exit\n";
}

void searchMenu(LogManager &mgr)
{
    if (!mgr.hasLogs()) { cout << "Load a log file first.\n"; return; }
    cout << "\n1. By IP address\n2. By date/time range\n3. By event type\n"
            "4. Errors only\n5. Suspicious activity only\n0. Back\n";
    int choice = promptInt("Choice: ");
    switch (choice)
    {
        case 1: {
            string ip = promptLine("Enter IP address: ");
            LogManager::printLogs(mgr.searchByIP(ip));
            break;
        }
        case 2: {
            string start = promptLine("Start (YYYY-MM-DD HH:MM:SS, blank = open): ");
            string end = promptLine("End (YYYY-MM-DD HH:MM:SS, blank = open): ");
            LogManager::printLogs(mgr.searchByDateRange(start, end));
            break;
        }
        case 3: {
            string type = promptLine("Enter event type (e.g. LOGIN, REQUEST): ");
            LogManager::printLogs(mgr.searchByEventType(type));
            break;
        }
        case 4:
            LogManager::printLogs(mgr.filterErrors());
            break;
        case 5:
            LogManager::printLogs(mgr.filterSuspicious());
            break;
        default:
            break;
    }
}

void exportMenu(LogManager &mgr, const string &sourceFile)
{
    if (!mgr.hasLogs()) { cout << "Load a log file first.\n"; return; }
    cout << "\n1. Full text monitoring report\n2. All log entries -> CSV\n3. Alerts -> CSV\n0. Back\n";
    int choice = promptInt("Choice: ");
    switch (choice)
    {
        case 1: {
            string path = promptLine("Output path (e.g. report.txt): ");
            cout << (mgr.generateReport(path, sourceFile) ? "Report written to " + path : "Failed to write report.") << endl;
            break;
        }
        case 2: {
            string path = promptLine("Output path (e.g. entries.csv): ");
            // re-use filterErrors()/searchBy* is overkill here; export everything via a full scan
            vector<Log> all = mgr.searchByDateRange("", ""); // empty range == all entries
            cout << (mgr.exportLogsCSV(path, all) ? "CSV written to " + path : "Failed to write CSV.") << endl;
            break;
        }
        case 3: {
            string path = promptLine("Output path (e.g. alerts.csv): ");
            cout << (mgr.exportAlertsCSV(path) ? "CSV written to " + path : "Failed to write CSV.") << endl;
            break;
        }
        default:
            break;
    }
}

// =================================================================
// MAIN
// =================================================================
int main()
{
    LogManager mgr;
    string loadedFile;
    bool running = true;

    cout << "Network Monitoring & Log Analysis System - CLI Dashboard\n";

    while (running)
    {
        printMenu();
        int choice = promptInt("Select an option: ");

        switch (choice)
        {
            case 1: {
                string path = promptLine("Enter path to log file: ");
                if (mgr.loadLogs(path))
                {
                    loadedFile = path;
                    cout << "Load complete.\n";
                    mgr.printProcessingStats();
                    mgr.detectThreats();
                    cout << "Threat detection run: " << mgr.getAlerts().size() << " alert(s) found.\n";
                }
                break;
            }
            case 2:
                mgr.printStatistics();
                break;
            case 3:
                if (!mgr.hasLogs()) { cout << "Load a log file first.\n"; break; }
                mgr.detectThreats();
                mgr.printAlerts();
                break;
            case 4:
                searchMenu(mgr);
                break;
            case 5:
                exportMenu(mgr, loadedFile);
                break;
            case 6: {
                string path = promptLine("Enter path to blocked IP list file: ");
                cout << (mgr.loadBlockedIPs(path) ? "Blocked IP list loaded." : "Could not load file.") << endl;
                break;
            }
            case 7: {
                CustomRule rule;
                rule.name = promptLine("Rule name: ");
                rule.eventType = promptLine("Event type to match (blank = any): ");
                string statusStr = promptLine("Minimum status code to match (blank = any): ");
                rule.minStatusCode = statusStr.empty() ? -1 : stoi(statusStr);
                rule.threshold = promptInt("Occurrence threshold to trigger alert: ");
                rule.severity = "MEDIUM";
                mgr.addCustomRule(rule);
                cout << "Custom rule added. Re-run threat detection (option 3) to apply it.\n";
                break;
            }
            case 8: {
                long excessive = promptInt("Excessive request threshold per IP: ");
                long failedLogin = promptInt("Failed login threshold per IP: ");
                cout << "Traffic spike multiplier (e.g. 3): ";
                double mult; cin >> mult; cin.ignore();
                long baseline = promptInt("Minimum average hourly baseline before spike checks apply: ");
                mgr.setThresholds(excessive, failedLogin, mult, baseline);
                cout << "Thresholds updated.\n";
                break;
            }
            case 0:
                running = false;
                break;
            default:
                cout << "Unknown option.\n";
        }
    }

    cout << "Goodbye.\n";
    return 0;
}
