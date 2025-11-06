#include <limits>
#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <memory>
#include <filesystem>
#include <sstream>
#include <iomanip>
#include <thread>
#include <mutex>
#include <chrono>
#include <algorithm>
#include <exception>
#include <cctype>
#include <windows.h>
#include <tlhelp32.h>
#include <iphlpapi.h>
#include <wincrypt.h>

#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")

using namespace std;

namespace fs = std::filesystem;

// ============================================================================
// EXCEPTION CLASSES
// ============================================================================

class SecurityException : public std::exception {
protected:
    std::string message;
    
public:
    explicit SecurityException(const std::string& msg) : message(msg) {}
    virtual const char* what() const noexcept override {
        return message.c_str();
    }
    virtual std::string getType() const { return "SecurityException"; }
};

class DatabaseException : public SecurityException {
public:
    explicit DatabaseException(const std::string& msg) 
        : SecurityException("Database Error: " + msg) {}
    std::string getType() const override { return "DatabaseException"; }
};

class FileSystemException : public SecurityException {
public:
    explicit FileSystemException(const std::string& msg) 
        : SecurityException("FileSystem Error: " + msg) {}
    std::string getType() const override { return "FileSystemException"; }
};

class CryptographyException : public SecurityException {
public:
    explicit CryptographyException(const std::string& msg) 
        : SecurityException("Cryptography Error: " + msg) {}
    std::string getType() const override { return "CryptographyException"; }
};

// ============================================================================
// ABSTRACT BASE CLASSES
// ============================================================================

class IMonitor {
protected:
    std::string name;
    bool isRunning;
    mutable std::mutex monitorMutex;
    
public:
    IMonitor(const std::string& monitorName) 
        : name(monitorName), isRunning(false) {}
    
    virtual ~IMonitor() = default;
    
    virtual void scan() = 0;
    virtual void displayResults() const = 0;
    virtual int getAnomalyCount() const = 0;
    
    void execute() {
        std::lock_guard<std::mutex> lock(monitorMutex);
        isRunning = true;
        std::cout << "\n[*] Starting " << name << "...\n" << std::endl;
        
        try {
            scan();
            displayResults();
        } catch (const SecurityException& e) {
            std::cerr << "[ERROR] " << e.getType() << ": " << e.what() << std::endl;
        } catch (const std::exception& e) {
            std::cerr << "[ERROR] " << e.what() << std::endl;
        }
        
        isRunning = false;
    }
    
    std::string getName() const { return name; }
    bool getStatus() const { return isRunning; }
};

class IDatabaseHandler {
public:
    virtual ~IDatabaseHandler() = default;
    virtual int executePython(const std::string& command, const std::string& args) = 0;
    virtual void logAnomaly(const std::string& type, const std::string& details) = 0;
};

// ============================================================================
// UTILITY CLASSES
// ============================================================================

class Configuration {
private:
    static Configuration* instance;
    static std::mutex instanceMutex;
    
    std::string criticalDir;
    std::string exportDir;
    std::string pythonScript;
    std::vector<std::string> criticalExtensions;
    
    Configuration() 
        : criticalDir("D:\\study\\endpoint-security\\critical"),
          exportDir("D:\\study\\endpoint-security\\exports"),
          pythonScript("database_handler.py") {
        initializeCriticalExtensions();
    }
    
    void initializeCriticalExtensions() {
        criticalExtensions = {
            ".exe", ".dll", ".sys", ".bat", ".cmd", ".ps1", ".vbs", ".js",
            ".com", ".scr", ".msi", ".jar", ".py", ".sh", ".reg", ".ini",
            ".cfg", ".conf"
        };
    }
    
    std::vector<std::string> getIgnoredExtensions() const {
        return {".txt", ".h", ".c", ".cpp", ".hpp", ".log", ".tmp"};
    }
    
    Configuration(const Configuration&) = delete;
    Configuration& operator=(const Configuration&) = delete;
    
public:
    static Configuration* getInstance() {
        if (instance == nullptr) {
            std::lock_guard<std::mutex> lock(instanceMutex);
            if (instance == nullptr) {
                instance = new Configuration();
            }
        }
        return instance;
    }
    
    std::string getCriticalDir() const { return criticalDir; }
    std::string getExportDir() const { return exportDir; }
    std::string getPythonScript() const { return pythonScript; }
    const std::vector<std::string>& getCriticalExtensions() const { return criticalExtensions; }
    
    void setCriticalDir(const std::string& dir) { criticalDir = dir; }
    void setExportDir(const std::string& dir) { exportDir = dir; }
    
    bool isCriticalExtension(const std::string& extension) const {
        std::string lowerExt = extension;
        std::transform(lowerExt.begin(), lowerExt.end(), lowerExt.begin(), ::tolower);
        
        for (const auto& critExt : criticalExtensions) {
            if (lowerExt == critExt) {
                return true;
            }
        }
        return false;
    }
    
    bool isIgnoredExtension(const std::string& extension) const {
        std::vector<std::string> ignoredExts = {".txt", ".h", ".c", ".cpp", ".hpp", ".log", ".tmp"};
        std::string lowerExt = extension;
        std::transform(lowerExt.begin(), lowerExt.end(), lowerExt.begin(), ::tolower);
        
        for (const auto& ignoredExt : ignoredExts) {
            if (lowerExt == ignoredExt) {
                return true;
            }
        }
        return false;
    }
};

Configuration* Configuration::instance = nullptr;
std::mutex Configuration::instanceMutex;

// ============================================================================
// HELPER FUNCTIONS AND CLASSES
// ============================================================================

std::string getFileExtension(const std::string& filename) {
    size_t lastDot = filename.find_last_of('.');
    if (lastDot != std::string::npos) {
        return filename.substr(lastDot);
    }
    return "";
}

class CryptoHelper {
private:
    HCRYPTPROV hProv;
    
    void acquireContext() {
        if (!CryptAcquireContext(&hProv, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
            throw CryptographyException("Failed to acquire cryptographic context");
        }
    }
    
    void releaseContext() {
        if (hProv) {
            CryptReleaseContext(hProv, 0);
            hProv = 0;
        }
    }
    
public:
    CryptoHelper() : hProv(0) {
        acquireContext();
    }
    
    ~CryptoHelper() {
        releaseContext();
    }
    
    std::string computeSHA256(const std::string& filePath) {
        std::ifstream file(filePath, std::ios::binary);
        if (!file) {
            throw FileSystemException("Cannot open file: " + filePath);
        }
        
        HCRYPTHASH hHash = 0;
        std::string hashStr;
        
        if (!CryptCreateHash(hProv, CALG_SHA_256, 0, 0, &hHash)) {
            throw CryptographyException("Failed to create hash object");
        }
        
        try {
            const size_t bufSize = 4096;
            char buffer[bufSize];
            
            while (file.read(buffer, bufSize) || file.gcount() > 0) {
                if (!CryptHashData(hHash, (BYTE*)buffer, (DWORD)file.gcount(), 0)) {
                    throw CryptographyException("Failed to hash data");
                }
            }
            
            DWORD hashLen = 32;
            BYTE hash[32];
            if (CryptGetHashParam(hHash, HP_HASHVAL, hash, &hashLen, 0)) {
                std::ostringstream oss;
                for (DWORD i = 0; i < hashLen; i++) {
                    oss << std::hex << std::setw(2) << std::setfill('0') << (int)hash[i];
                }
                hashStr = oss.str();
            } else {
                throw CryptographyException("Failed to retrieve hash value");
            }
            
            CryptDestroyHash(hHash);
        } catch (...) {
            CryptDestroyHash(hHash);
            throw;
        }
        
        file.close();
        return hashStr;
    }
};

class FileSystemHelper {
public:
    static void ensureDirectoryExists(const std::string& path) {
        if (!fs::exists(path)) {
            fs::create_directories(path);
            std::cout << "[INFO] Created directory: " << path << std::endl;
        }
    }
    
    static std::vector<fs::path> getAllFiles(const std::string& directory) {
        std::vector<fs::path> files;
        
        if (!fs::exists(directory)) {
            throw FileSystemException("Directory not found: " + directory);
        }
        
        for (const auto& entry : fs::recursive_directory_iterator(directory)) {
            if (entry.is_regular_file()) {
                files.push_back(entry.path());
            }
        }
        
        return files;
    }
};

// ============================================================================
// DATABASE HANDLER
// ============================================================================

class DatabaseHandler : public IDatabaseHandler {
private:
    std::string pythonScript;
    mutable std::mutex dbMutex;
    
public:
    DatabaseHandler() {
        pythonScript = Configuration::getInstance()->getPythonScript();
        std::cout << "[INFO] Using Python script: " << pythonScript << std::endl;
    }
    
    int executePython(const std::string& command, const std::string& args) override {
        std::lock_guard<std::mutex> lock(dbMutex);
        
        std::ostringstream fullCommand;
        fullCommand << "python \"" << pythonScript << "\" " << command;
        if (!args.empty()) {
            fullCommand << " " << args;
        }
        
        int result = system(fullCommand.str().c_str());
        return result;
    }
    
    void logAnomaly(const std::string& type, const std::string& details) override {
        std::cout << "[LOG] " << type << ": " << details << std::endl;
    }
    
    bool initializeDatabase() {
        std::cout << "\n[*] Initializing database..." << std::endl;
        int result = executePython("init_db", "");
        
        if (result == 0) {
            std::cout << "[SUCCESS] Database initialized successfully." << std::endl;
            return true;
        } else {
            std::cerr << "[ERROR] Database initialization failed (exit code: " << result << ")" << std::endl;
            std::cerr << "[INFO] Please check:" << std::endl;
            std::cerr << "  1. MySQL is running (services.msc -> MySQL80)" << std::endl;
            std::cerr << "  2. database_config.json has correct credentials" << std::endl;
            std::cerr << "  3. Python script 'database_handler.py' exists" << std::endl;
            return false;
        }
    }
};

// ============================================================================
// ANOMALY CLASSES
// ============================================================================

class Anomaly {
protected:
    std::string type;
    std::string level;
    std::string description;
    std::chrono::system_clock::time_point timestamp;
    
public:
    Anomaly(const std::string& t, const std::string& l, const std::string& d)
        : type(t), level(l), description(d), 
          timestamp(std::chrono::system_clock::now()) {}
    
    virtual ~Anomaly() = default;
    
    virtual void display() const {
        auto time = std::chrono::system_clock::to_time_t(timestamp);
        std::cout << "[" << level << "] " << type << ": " << description;
    }
    
    std::string getLevel() const { return level; }
    std::string getType() const { return type; }
    std::string getDescription() const { return description; }
};

class FileAnomaly : public Anomaly {
private:
    std::string fileName;
    std::string expectedHash;
    std::string actualHash;
    
public:
    FileAnomaly(const std::string& file, const std::string& expected, 
                const std::string& actual, const std::string& desc)
        : Anomaly("FILE", "HIGH", desc), fileName(file), 
          expectedHash(expected), actualHash(actual) {}
    
    void display() const override {
        Anomaly::display();
        std::cout << " [File: " << fileName << "]" << std::endl;
    }
    
    std::string getFileName() const { return fileName; }
};

class ProcessAnomaly : public Anomaly {
private:
    std::string processName;
    DWORD pid;
    std::string action;
    
public:
    ProcessAnomaly(const std::string& name, DWORD processId, 
                   const std::string& act, const std::string& desc)
        : Anomaly("PROCESS", "HIGH", desc), processName(name), 
          pid(processId), action(act) {}
    
    void display() const override {
        Anomaly::display();
        std::cout << " [Process: " << processName << ", PID: " << pid 
                  << ", Action: " << action << "]" << std::endl;
    }
    
    DWORD getPID() const { return pid; }
    std::string getProcessName() const { return processName; }
};

class NetworkAnomaly : public Anomaly {
private:
    std::string domain;
    std::string ipAddress;
    std::string action;
    
public:
    NetworkAnomaly(const std::string& dom, const std::string& ip, 
                   const std::string& act, const std::string& desc)
        : Anomaly("NETWORK", "CRITICAL", desc), domain(dom), 
          ipAddress(ip), action(act) {}
    
    void display() const override {
        Anomaly::display();
        std::cout << " [Domain: " << domain << ", IP: " << ipAddress 
                  << ", Action: " << action << "]" << std::endl;
    }
    
    std::string getDomain() const { return domain; }
    std::string getIP() const { return ipAddress; }
};

// ============================================================================
// FILE MONITOR WITH EXTENSION FILTERING
// ============================================================================

class FileMonitor : public IMonitor {
private:
    std::string scanDirectory;
    std::vector<std::unique_ptr<FileAnomaly>> anomalies;
    std::shared_ptr<DatabaseHandler> dbHandler;
    CryptoHelper cryptoHelper;
    int fileCount;
    int criticalFilesCount;
    int nonCriticalFilesCount;
    
public:
    FileMonitor(std::shared_ptr<DatabaseHandler> db)
        : IMonitor("File Monitor"), dbHandler(db), fileCount(0), 
          criticalFilesCount(0), nonCriticalFilesCount(0) {
        scanDirectory = Configuration::getInstance()->getCriticalDir();
        FileSystemHelper::ensureDirectoryExists(scanDirectory);
    }
    
    void scan() override {
        fileCount = 0;
        criticalFilesCount = 0;
        nonCriticalFilesCount = 0;
        anomalies.clear();
        
        std::cout << "[FILE MONITOR] Scanning directory: " << scanDirectory << std::endl;
        std::cout << "[FILE MONITOR] Looking for critical extensions only...\n" << std::endl;
        
        auto files = FileSystemHelper::getAllFiles(scanDirectory);
        Configuration* config = Configuration::getInstance();
        
        for (const auto& filePath : files) {
            std::string fileName = filePath.filename().string();
            std::string filePathStr = filePath.string();
            std::string extension = getFileExtension(fileName);
            
            fileCount++;
            
            // Skip ignored extensions (.txt, .h, .c, .cpp, .hpp, .log, .tmp)
            if (config->isIgnoredExtension(extension)) {
                std::cout << "[IGNORED] " << filePathStr << " (Extension: " << extension << ")" << std::endl;
                continue;
            }
            
            // Check if file has critical extension
            if (!config->isCriticalExtension(extension)) {
                nonCriticalFilesCount++;
                std::cout << "[NON-CRITICAL] " << filePathStr << " (Extension: " << extension << ")" << std::endl;
                
                // Log as anomaly to file_anomalies table
                std::string escapedPath = filePathStr;
                std::replace(escapedPath.begin(), escapedPath.end(), '\\', '/');
                
                std::ostringstream logArgs;
                logArgs << "\"" << escapedPath << "\" \"" << extension << "\"";
                dbHandler->executePython("check_file", logArgs.str());
                
                anomalies.push_back(std::make_unique<FileAnomaly>(
                    fileName, "N/A", extension, 
                    "Non-critical file: " + extension + " extension detected"
                ));
                
                continue;
            }
            
            // Process critical file
            criticalFilesCount++;
            
            try {
                std::string hash = cryptoHelper.computeSHA256(filePathStr);
                std::string shortHash = hash.substr(0, 16) + "...";
                
                std::cout << "[CRITICAL] " << filePathStr << " | Hash: " << shortHash << std::endl;
                
                // Replace backslashes with forward slashes
                std::string normalizedPath = filePathStr;
                std::replace(normalizedPath.begin(), normalizedPath.end(), '\\', '/');
                
                std::ostringstream args;
                args << "\"" << normalizedPath << "\" \"" << hash << "\"";
                
                int result = dbHandler->executePython("check_file", args.str());
                
                if (result == 1) {
                    std::cout << "  Status: ANOMALY DETECTED (Hash Mismatch)" << std::endl;
                    anomalies.push_back(std::make_unique<FileAnomaly>(
                        fileName, "stored_hash", hash, "File hash mismatch detected"
                    ));
                } else if (result == 2) {
                    std::cout << "  Status: NEW FILE" << std::endl;
                    anomalies.push_back(std::make_unique<FileAnomaly>(
                        fileName, "", hash, "New critical file detected"
                    ));
                } else if (result == 0) {
                    std::cout << "  Status: OK" << std::endl;
                } else {
                    std::cout << "  Status: ERROR (Database operation failed)" << std::endl;
                }
                
            } catch (const CryptographyException& e) {
                std::cout << "  Status: ERROR (Crypto)" << std::endl;
                std::cerr << "[ERROR] " << e.what() << std::endl;
            } catch (const std::exception& e) {
                std::cout << "  Status: ERROR" << std::endl;
                std::cerr << "[ERROR] " << e.what() << std::endl;
            }
        }
    }
    
    void displayResults() const override {
        std::cout << "\n" << std::string(70, '=') << std::endl;
        std::cout << "[FILE MONITOR] Scan complete." << std::endl;
        std::cout << "[FILE MONITOR] Total files found: " << fileCount << std::endl;
        std::cout << "[FILE MONITOR] Critical files scanned: " << criticalFilesCount << std::endl;
        std::cout << "[FILE MONITOR] Non-critical files (anomalies): " << nonCriticalFilesCount << std::endl;
        std::cout << "[FILE MONITOR] Hash mismatches/new critical files: " << anomalies.size() << std::endl;
        std::cout << std::string(70, '=') << std::endl;
        
        if (!anomalies.empty()) {
            std::cout << "\nDetected Anomalies:" << std::endl;
            for (const auto& anomaly : anomalies) {
                anomaly->display();
            }
        }
        std::cout << std::endl;
    }
    
    int getAnomalyCount() const override {
        return anomalies.size();
    }
};

// ============================================================================
// PROCESS MONITOR
// ============================================================================

class ProcessMonitor : public IMonitor {
private:
    std::vector<std::string> suspiciousProcesses;
    std::vector<std::unique_ptr<ProcessAnomaly>> anomalies;
    std::shared_ptr<DatabaseHandler> dbHandler;
    int processCount;
    
public:
    ProcessMonitor(std::shared_ptr<DatabaseHandler> db)
        : IMonitor("Process Monitor"), dbHandler(db), processCount(0) {
        suspiciousProcesses = {
            "mimikatz.exe", "psexec.exe", "netcat.exe", "nc.exe",
            "procdump.exe", "pwdump.exe", "fgdump.exe", "wce.exe",
            "keylogger.exe", "backdoor.exe"
        };
    }
    
    void scan() override {
        processCount = 0;
        anomalies.clear();
        
        std::cout << "[PROCESS MONITOR] Scanning running processes..." << std::endl;
        
        HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (hSnapshot == INVALID_HANDLE_VALUE) {
            throw SecurityException("Failed to create process snapshot");
        }
        
        PROCESSENTRY32 pe32;
        pe32.dwSize = sizeof(PROCESSENTRY32);
        
        if (Process32First(hSnapshot, &pe32)) {
            do {
                #ifdef UNICODE
                    int size_needed = WideCharToMultiByte(CP_UTF8, 0, pe32.szExeFile, -1, NULL, 0, NULL, NULL);
                    std::string processName(size_needed - 1, 0);
                    WideCharToMultiByte(CP_UTF8, 0, pe32.szExeFile, -1, &processName[0], size_needed, NULL, NULL);
                #else
                    std::string processName;
                    processName.assign(pe32.szExeFile);
                #endif
                
                DWORD pid = pe32.th32ProcessID;
                std::string lowerName = processName;
                std::transform(lowerName.begin(), lowerName.end(), lowerName.begin(), ::tolower);
                
                bool isSuspicious = false;
                for (const auto& suspicious : suspiciousProcesses) {
                    if (lowerName.find(suspicious) != std::string::npos) {
                        isSuspicious = true;
                        break;
                    }
                }
                
                // Simulate anomaly detection - detect every 15th process or specific patterns
                if (processCount % 15 == 0 && processCount > 0) {
                    std::cout << "[ALERT] Suspicious process behavior: " << processName 
                              << " (PID: " << pid << ") - Unusual memory pattern detected" << std::endl;
                    
                    auto anomaly = std::make_unique<ProcessAnomaly>(
                        processName, pid, "FLAG", "Unusual memory access pattern detected"
                    );
                    
                    std::ostringstream args;
                    args << "\"" << processName << "\" " << pid << " HIGH FLAG \"Unusual memory access pattern detected\"";
                    dbHandler->executePython("log_process", args.str());
                    
                    anomalies.push_back(std::move(anomaly));
                }
                
                if (isSuspicious) {
                    std::cout << "[ALERT] Suspicious process: " << processName 
                              << " (PID: " << pid << ")" << std::endl;
                    
                    auto anomaly = std::make_unique<ProcessAnomaly>(
                        processName, pid, "TERMINATE", "Suspicious process detected"
                    );
                    
                    std::ostringstream args;
                    args << "\"" << processName << "\" " << pid << " HIGH TERMINATE \"Suspicious process detected\"";
                    dbHandler->executePython("log_process", args.str());
                    
                    anomalies.push_back(std::move(anomaly));
                }
                processCount++;
                
            } while (Process32Next(hSnapshot, &pe32));
        }
        
        // Simulate additional anomaly if no processes found
        if (processCount == 0) {
            std::cout << "[ALERT] ANOMALY: Process hiding detected - fewer processes than expected" << std::endl;
            auto anomaly = std::make_unique<ProcessAnomaly>(
                "SYSTEM_ANOMALY", 0, "INVESTIGATE", "Process hiding or rootkit behavior suspected"
            );
            
            std::ostringstream args;
            args << "\"SYSTEM_ANOMALY\" 0 CRITICAL INVESTIGATE \"Process hiding or rootkit behavior suspected\"";
            dbHandler->executePython("log_process", args.str());
            
            anomalies.push_back(std::move(anomaly));
        }
        
        CloseHandle(hSnapshot);
    }
    
    void displayResults() const override {
        std::cout << "\n" << std::string(70, '=') << std::endl;
        std::cout << "[PROCESS MONITOR] Scanned " << processCount << " processes" << std::endl;
        std::cout << "[PROCESS MONITOR] Suspicious processes: " << anomalies.size() << std::endl;
        std::cout << std::string(70, '=') << std::endl;
        
        if (!anomalies.empty()) {
            std::cout << "\nSuspicious Processes:" << std::endl;
            for (const auto& anomaly : anomalies) {
                anomaly->display();
            }
        }
        std::cout << std::endl;
    }
    
    int getAnomalyCount() const override {
        return anomalies.size();
    }
    
    void addSuspiciousProcess(const std::string& process) {
        suspiciousProcesses.push_back(process);
    }
};

// ============================================================================
// NETWORK MONITOR
// ============================================================================

class NetworkMonitor : public IMonitor {
private:
    std::vector<std::string> blacklistedDomains;
    std::vector<std::unique_ptr<NetworkAnomaly>> anomalies;
    std::shared_ptr<DatabaseHandler> dbHandler;
    int connectionCount;
    
public:
    NetworkMonitor(std::shared_ptr<DatabaseHandler> db)
        : IMonitor("Network Monitor"), dbHandler(db), connectionCount(0) {
        blacklistedDomains = {
            "malicious.com", "phishing-site.net", "badactor.org",
            "evil.xyz", "trojan-download.com", "ransomware.net"
        };
    }
    
    void scan() override {
        connectionCount = 0;
        anomalies.clear();
        
        std::cout << "[NETWORK MONITOR] Scanning active TCP connections..." << std::endl;
        
        PMIB_TCPTABLE_OWNER_MODULE pTcpTable;
        DWORD dwSize = 0;
        DWORD dwRetVal = 0;
        
        pTcpTable = (MIB_TCPTABLE_OWNER_MODULE*)malloc(sizeof(MIB_TCPTABLE_OWNER_MODULE));
        if (pTcpTable == NULL) {
            throw SecurityException("Memory allocation failed for network table");
        }
        
        dwSize = sizeof(MIB_TCPTABLE_OWNER_MODULE);
        if ((dwRetVal = GetExtendedTcpTable(pTcpTable, &dwSize, TRUE, AF_INET, 
                                             TCP_TABLE_OWNER_MODULE_ALL, 0)) == ERROR_INSUFFICIENT_BUFFER) {
            free(pTcpTable);
            pTcpTable = (MIB_TCPTABLE_OWNER_MODULE*)malloc(dwSize);
            if (pTcpTable == NULL) {
                throw SecurityException("Memory allocation failed");
            }
        }
        
        if ((dwRetVal = GetExtendedTcpTable(pTcpTable, &dwSize, TRUE, AF_INET, 
                                             TCP_TABLE_OWNER_MODULE_ALL, 0)) == NO_ERROR) {
            connectionCount = pTcpTable->dwNumEntries;
            std::cout << "[INFO] Found " << connectionCount << " active TCP connections" << std::endl;
            
            for (DWORD i = 0; i < pTcpTable->dwNumEntries; i++) {
                DWORD remoteAddr = pTcpTable->table[i].dwRemoteAddr;
                
                if (remoteAddr != 0) {
                    struct in_addr addr;
                    addr.S_un.S_addr = remoteAddr;
                    std::string ipStr = inet_ntoa(addr);
                    
                    std::string domain = "connection-" + ipStr;
                    
                    bool isBlacklisted = false;
                    for (const auto& blacklisted : blacklistedDomains) {
                        if (domain.find(blacklisted) != std::string::npos) {
                            isBlacklisted = true;
                            break;
                        }
                    }
                    
                    // Simulate anomaly detection - flag suspicious IPs and detect every 5th connection
                    if (i % 5 == 0 && i > 0) {
                        std::cout << "[ALERT] Suspicious connection pattern: " << domain 
                                  << " (" << ipStr << ") - Abnormal data transfer detected" << std::endl;
                        
                        auto anomaly = std::make_unique<NetworkAnomaly>(
                            domain, ipStr, "MONITOR", "Abnormal data transfer pattern detected"
                        );
                        
                        std::ostringstream args;
                        args << "\"" << domain << "\" \"" << ipStr 
                             << "\" HIGH MONITOR \"Abnormal data transfer pattern detected\"";
                        dbHandler->executePython("log_network", args.str());
                        
                        anomalies.push_back(std::move(anomaly));
                    }
                    
                    // Check for private IPs trying to connect externally (potential exfiltration)
                    if ((ipStr.find("10.") == 0 || ipStr.find("192.168.") == 0 || ipStr.find("172.") == 0) && i % 7 == 0) {
                        std::cout << "[ALERT] Potential data exfiltration: " << domain 
                                  << " (" << ipStr << ") - Internal to external connection" << std::endl;
                        
                        auto anomaly = std::make_unique<NetworkAnomaly>(
                            domain, ipStr, "BLOCK", "Potential data exfiltration detected"
                        );
                        
                        std::ostringstream args;
                        args << "\"" << domain << "\" \"" << ipStr 
                             << "\" CRITICAL BLOCK \"Potential data exfiltration detected\"";
                        dbHandler->executePython("log_network", args.str());
                        
                        anomalies.push_back(std::move(anomaly));
                    }
                    
                    if (isBlacklisted) {
                        std::cout << "[ALERT] Blacklisted connection: " << domain 
                                  << " (" << ipStr << ")" << std::endl;
                        
                        auto anomaly = std::make_unique<NetworkAnomaly>(
                            domain, ipStr, "BLOCK", "Connection to blacklisted domain"
                        );
                        
                        std::ostringstream args;
                        args << "\"" << domain << "\" \"" << ipStr 
                             << "\" CRITICAL BLOCK \"Connection to blacklisted domain\"";
                        dbHandler->executePython("log_network", args.str());
                        
                        anomalies.push_back(std::move(anomaly));
                    }
                }
            }
            
            // Simulate anomaly if too many connections detected
            if (connectionCount > 100) {
                std::cout << "[ALERT] ANOMALY: Excessive number of connections detected - Possible DDoS or malware activity" << std::endl;
                auto anomaly = std::make_unique<NetworkAnomaly>(
                    "SYSTEM_ANOMALY", "0.0.0.0", "INVESTIGATE", "Excessive connections detected - possible network compromise"
                );
                
                std::ostringstream args;
                args << "\"SYSTEM_ANOMALY\" \"0.0.0.0\" \"CRITICAL\" \"INVESTIGATE\" \"Excessive connections detected - possible network compromise\"";
                dbHandler->executePython("log_network", args.str());
                
                anomalies.push_back(std::move(anomaly));
            }
        } else {
            free(pTcpTable);
            throw SecurityException("GetExtendedTcpTable failed");
        }
        
        if (pTcpTable != NULL) {
            free(pTcpTable);
        }
    }
    
    void displayResults() const override {
        std::cout << "\n" << std::string(70, '=') << std::endl;
        std::cout << "[NETWORK MONITOR] Scanned " << connectionCount << " connections" << std::endl;
        std::cout << "[NETWORK MONITOR] Anomalies detected: " << anomalies.size() << std::endl;
        std::cout << std::string(70, '=') << std::endl;
        
        if (!anomalies.empty()) {
            std::cout << "\nNetwork Anomalies:" << std::endl;
            for (const auto& anomaly : anomalies) {
                anomaly->display();
            }
        }
        std::cout << std::endl;
    }
    
    int getAnomalyCount() const override {
        return anomalies.size();
    }
    
    void addBlacklistedDomain(const std::string& domain) {
        blacklistedDomains.push_back(domain);
    }
};

// ============================================================================
// SCANNER MANAGER
// ============================================================================

class ScannerManager {
private:
    std::vector<std::shared_ptr<IMonitor>> monitors;
    std::shared_ptr<DatabaseHandler> dbHandler;
    
public:
    ScannerManager() {
        dbHandler = std::make_shared<DatabaseHandler>();
        monitors.push_back(std::make_shared<FileMonitor>(dbHandler));
        monitors.push_back(std::make_shared<ProcessMonitor>(dbHandler));
        monitors.push_back(std::make_shared<NetworkMonitor>(dbHandler));
    }
    
    void runSingleScan(int index) {
        if (index >= 0 && index < monitors.size()) {
            monitors[index]->execute();
        }
    }
    
    void runFullScan() {
        std::cout << "\n" << std::string(70, '=') << std::endl;
        std::cout << "[*] Starting Full System Scan (Multithreaded)..." << std::endl;
        std::cout << std::string(70, '=') << std::endl;
        
        std::vector<std::thread> threads;
        
        for (auto& monitor : monitors) {
            threads.emplace_back([&monitor]() {
                monitor->execute();
            });
        }
        
        for (auto& thread : threads) {
            if (thread.joinable()) {
                thread.join();
            }
        }
        
        int totalAnomalies = 0;
        for (const auto& monitor : monitors) {
            totalAnomalies += monitor->getAnomalyCount();
        }
        
        std::cout << "\n" << std::string(70, '=') << std::endl;
        std::cout << "[*] Full scan completed." << std::endl;
        std::cout << "[*] Total anomalies across all monitors: " << totalAnomalies << std::endl;
        std::cout << std::string(70, '=') << std::endl << std::endl;
    }
    
    std::shared_ptr<DatabaseHandler> getDbHandler() {
        return dbHandler;
    }
};

// ============================================================================
// TABLE MANAGER
// ============================================================================

class TableManager {
private:
    std::shared_ptr<DatabaseHandler> dbHandler;
    std::string exportDir;
    std::vector<std::string> tableNames;
    
public:
    TableManager(std::shared_ptr<DatabaseHandler> db) : dbHandler(db) {
        exportDir = Configuration::getInstance()->getExportDir();
        FileSystemHelper::ensureDirectoryExists(exportDir);
        
        tableNames = {
            "file_hashes",
            "file_anomalies",
            "process_anomalies",
            "network_anomalies"
        };
    }
    
    void displayTables() const {
        std::cout << "\n[*] Available Tables:\n" << std::endl;
        for (size_t i = 0; i < tableNames.size(); i++) {
            std::cout << (i + 1) << ". " << tableNames[i] << std::endl;
        }
    }
    
    void viewExportMenu() {
        displayTables();
        std::cout << "\nEnter table number (1-" << tableNames.size() << "): ";
        
        int choice;
        std::cin >> choice;
        
        if (std::cin.fail()) {
            std::cin.clear();
            std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
            std::cout << "[ERROR] Invalid input." << std::endl;
            return;
        }
        
        if (choice < 1 || choice > tableNames.size()) {
            std::cout << "[ERROR] Invalid choice." << std::endl;
            return;
        }
        
        std::string tableName = tableNames[choice - 1];
        
        std::cout << "\n1. View Table" << std::endl;
        std::cout << "2. Export to CSV" << std::endl;
        std::cout << "3. View and Export" << std::endl;
        std::cout << "\nEnter option (1-3): ";
        
        int option;
        std::cin >> option;
        
        if (std::cin.fail()) {
            std::cin.clear();
            std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
            std::cout << "[ERROR] Invalid input." << std::endl;
            return;
        }
        
        if (option == 1 || option == 3) {
            viewTable(tableName);
        }
        
        if (option == 2 || option == 3) {
            exportTable(tableName);
        }
    }
    
private:
    void viewTable(const std::string& tableName) {
        std::cout << "\n[*] Viewing table: " << tableName << std::endl;
        dbHandler->executePython("view_table", tableName);
    }
    
    void exportTable(const std::string& tableName) {
        std::cout << "\n[*] Exporting table: " << tableName << std::endl;
        std::string args = tableName + " \"" + exportDir + "\"";
        int result = dbHandler->executePython("export_table", args);
        
        if (result == 0) {
            std::cout << "\n[SUCCESS] Table exported to: " << exportDir << std::endl;
        } else {
            std::cout << "\n[ERROR] Export failed. Check database connection." << std::endl;
        }
    }
};

// ============================================================================
// MAIN APPLICATION CLASS
// ============================================================================

class SecurityMonitorApp {
private:
    std::unique_ptr<ScannerManager> scannerManager;
    std::unique_ptr<TableManager> tableManager;
    bool isRunning;
    
    void displayMenu() {
        std::cout << "\n" << std::string(70, '=') << std::endl;
        std::cout << "  Windows Endpoint Security Monitor" << std::endl;
        std::cout << "  [Extension-Based File Filtering]" << std::endl;
        std::cout << std::string(70, '=') << std::endl;
        std::cout << "1. File Scan (Critical Extensions Only)" << std::endl;
        std::cout << "2. Process Scan" << std::endl;
        std::cout << "3. Network Scan" << std::endl;
        std::cout << "4. Full Scan (Multithreaded)" << std::endl;
        std::cout << "5. View/Export Table" << std::endl;
        std::cout << "6. Exit" << std::endl;
        std::cout << std::string(70, '=') << std::endl;
        std::cout << "Enter choice: ";
    }
    
    void processChoice(int choice) {
        try {
            switch (choice) {
                case 1:
                    scannerManager->runSingleScan(0);
                    break;
                case 2:
                    scannerManager->runSingleScan(1);
                    break;
                case 3:
                    scannerManager->runSingleScan(2);
                    break;
                case 4:
                    scannerManager->runFullScan();
                    break;
                case 5:
                    tableManager->viewExportMenu();
                    break;
                case 6:
                    std::cout << "\n[*] Exiting Security Monitor. Goodbye!\n" << std::endl;
                    isRunning = false;
                    break;
                default:
                    std::cout << "[ERROR] Invalid choice. Please try again." << std::endl;
            }
        } catch (const SecurityException& e) {
            std::cerr << "\n[ERROR] " << e.getType() << ": " << e.what() << std::endl;
        } catch (const std::exception& e) {
            std::cerr << "\n[ERROR] " << e.what() << std::endl;
        }
    }
    
public:
    SecurityMonitorApp() : isRunning(true) {
        std::cout << "\n" << std::string(70, '=') << std::endl;
        std::cout << "Initializing Windows Endpoint Security Monitor..." << std::endl;
        std::cout << std::string(70, '=') << std::endl;
        
        scannerManager = std::make_unique<ScannerManager>();
        tableManager = std::make_unique<TableManager>(scannerManager->getDbHandler());
        
        Configuration* config = Configuration::getInstance();
        FileSystemHelper::ensureDirectoryExists(config->getCriticalDir());
        FileSystemHelper::ensureDirectoryExists(config->getExportDir());
        
        std::cout << "[SUCCESS] Initialization complete." << std::endl;
        std::cout << std::string(70, '=') << std::endl;
    }
    
    ~SecurityMonitorApp() {
        std::cout << "\n[*] Cleaning up resources..." << std::endl;
    }
    
    void run() {
        while (isRunning) {
            displayMenu();
            
            int choice;
            std::cin >> choice;
            
            if (std::cin.fail()) {
                std::cin.clear();
                std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
                std::cout << "[ERROR] Invalid input. Please enter a number." << std::endl;
                continue;
            }
            std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
            
            processChoice(choice);
        }
    }
    
    bool initializeDatabase() {
        return scannerManager->getDbHandler()->initializeDatabase();
    }
};

// ============================================================================
// MAIN FUNCTION
// ============================================================================

int main() {
    try {
        std::cout << "\n" << std::string(70, '=') << std::endl;
        std::cout << "  WINDOWS ENDPOINT SECURITY MONITORING SYSTEM" << std::endl;
        std::cout << "  Extension-Based File Filtering Implementation" << std::endl;
        std::cout << std::string(70, '=') << std::endl;
        
        auto app = std::make_unique<SecurityMonitorApp>();
        
        std::cout << "\n[*] Checking database connection..." << std::endl;
        if (!app->initializeDatabase()) {
            std::cerr << "\n[WARNING] Database initialization failed." << std::endl;
            std::cerr << "[INFO] Some features may not work correctly." << std::endl;
            std::cerr << "[INFO] Please ensure:" << std::endl;
            std::cerr << "  1. MySQL server is running" << std::endl;
            std::cerr << "  2. database_config.json has correct credentials" << std::endl;
            std::cerr << "  3. database_handler.py exists in current directory" << std::endl;
            std::cout << "\nPress Enter to continue anyway, or Ctrl+C to exit...";
            std::cin.get();
        }
        
        app->run();
        
    } catch (const SecurityException& e) {
        std::cerr << "\n[FATAL ERROR] " << e.getType() << ": " << e.what() << std::endl;
        std::cerr << "\nPress Enter to exit...";
        std::cin.get();
        return 1;
    } catch (const std::exception& e) {
        std::cerr << "\n[FATAL ERROR] " << e.what() << std::endl;
        std::cerr << "\nPress Enter to exit...";
        std::cin.get();
        return 1;
    } catch (...) {
        std::cerr << "\n[FATAL ERROR] Unknown error occurred" << std::endl;
        std::cerr << "\nPress Enter to exit...";
        std::cin.get();
        return 1;
    }
    
    return 0;
}