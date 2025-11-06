import mysql.connector
from mysql.connector import Error
import sys
import json
import os
import csv
from datetime import datetime

class DatabaseHandler:
    def __init__(self):
        self.connection = None
        self.cursor = None
        self.config = self.load_config()
        
    def load_config(self):
        """Load database configuration from JSON file or use defaults"""
        config_file = "database_config.json"
        
        if os.path.exists(config_file):
            try:
                with open(config_file, 'r') as f:
                    config = json.load(f)
                    print(f"[INFO] Loaded configuration from {config_file}")
                    return config
            except Exception as e:
                print(f"[WARNING] Could not load config file: {e}")
                print("[INFO] Using default configuration")
        else:
            print(f"[WARNING] {config_file} not found. Using default configuration.")
            print("[INFO] Please create database_config.json with your MySQL credentials.")
        
        # Default configuration
        return {
            "host": "localhost",
            "user": "security_user",
            "password": "SecurePass123",
            "database": "endpoint_security"
        }
    
    def connect(self):
        """Establish connection to MySQL database"""
        try:
            print(f"[*] Connecting to MySQL as '{self.config['user']}'@'{self.config['host']}'...")
            
            self.connection = mysql.connector.connect(
                host=self.config["host"],
                user=self.config["user"],
                password=self.config["password"],
                database=self.config["database"],
                charset='utf8mb4',
                collation='utf8mb4_general_ci'
            )
            
            if self.connection.is_connected():
                self.cursor = self.connection.cursor(buffered=True)
                print("[SUCCESS] Database connection established.")
                return True
        except Error as e:
            print(f"[ERROR] Database connection failed!")
            print(f"[ERROR] Error Code: {e.errno}")
            print(f"[ERROR] Message: {e.msg}")
            print("\n[TROUBLESHOOTING TIPS]:")
            print("1. Verify MySQL is running: services.msc → MySQL80")
            print("2. Check database_config.json has correct credentials")
            print("3. Try connecting manually: mysql -u root -p")
            print("4. Create new user if needed:")
            print("   CREATE USER 'endpoint_user'@'localhost' IDENTIFIED BY 'YourPassword';")
            print("   GRANT ALL PRIVILEGES ON *.* TO 'endpoint_user'@'localhost';")
            print("   FLUSH PRIVILEGES;")
            return False
        except Exception as e:
            print(f"[ERROR] Unexpected error: {e}")
            return False
    
    def disconnect(self):
        """Close database connection"""
        try:
            if self.cursor:
                self.cursor.close()
            if self.connection and self.connection.is_connected():
                self.connection.close()
                print("[INFO] Database connection closed.")
        except Exception as e:
            print(f"[WARNING] Error closing connection: {e}")
    
    def init_database(self):
        """Initialize database and create tables if they don't exist"""
        try:
            print("\n[*] Initializing database...")
            
            # Create database if not exists
            print("[*] Checking if database exists...")
            temp_conn = mysql.connector.connect(
                host=self.config["host"],
                user=self.config["user"],
                password=self.config["password"],
                charset='utf8mb4'
            )
            temp_cursor = temp_conn.cursor()
            
            # Create database
            temp_cursor.execute(f"CREATE DATABASE IF NOT EXISTS {self.config['database']} CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci")
            print(f"[SUCCESS] Database '{self.config['database']}' ready.")
            
            temp_cursor.close()
            temp_conn.close()
            
            # Connect to database
            if not self.connect():
                return False
            
            # Create file_hashes table
            print("[*] Creating file_hashes table...")
            self.cursor.execute("""
                CREATE TABLE IF NOT EXISTS file_hashes (
                    file_id INT AUTO_INCREMENT PRIMARY KEY,
                    file_name VARCHAR(500) NOT NULL UNIQUE,
                    file_hash VARCHAR(64) NOT NULL,
                    last_updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                    INDEX idx_filename (file_name(255)),
                    INDEX idx_hash (file_hash)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
            """)
            print("[OK] file_hashes table ready.")
            
            # Create file_anomalies table
            print("[*] Creating file_anomalies table...")
            self.cursor.execute("""
                CREATE TABLE IF NOT EXISTS file_anomalies (
                    anomaly_id INT AUTO_INCREMENT PRIMARY KEY,
                    file_id INT,
                    level VARCHAR(20) NOT NULL,
                    description TEXT,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (file_id) REFERENCES file_hashes(file_id) ON DELETE CASCADE,
                    INDEX idx_level (level),
                    INDEX idx_timestamp (timestamp)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
            """)
            print("[OK] file_anomalies table ready.")
            
            # Create process_anomalies table
            print("[*] Creating process_anomalies table...")
            self.cursor.execute("""
                CREATE TABLE IF NOT EXISTS process_anomalies (
                    process_id INT AUTO_INCREMENT PRIMARY KEY,
                    process_name VARCHAR(255) NOT NULL,
                    pid INT NOT NULL,
                    level VARCHAR(20) NOT NULL,
                    action VARCHAR(50),
                    description TEXT,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    INDEX idx_process_name (process_name),
                    INDEX idx_level (level),
                    INDEX idx_timestamp (timestamp)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
            """)
            print("[OK] process_anomalies table ready.")
            
            # Create network_anomalies table
            print("[*] Creating network_anomalies table...")
            self.cursor.execute("""
                CREATE TABLE IF NOT EXISTS network_anomalies (
                    network_id INT AUTO_INCREMENT PRIMARY KEY,
                    domain VARCHAR(255),
                    ip VARCHAR(45),
                    level VARCHAR(20) NOT NULL,
                    action VARCHAR(50),
                    description TEXT,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    INDEX idx_domain (domain),
                    INDEX idx_ip (ip),
                    INDEX idx_level (level),
                    INDEX idx_timestamp (timestamp)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
            """)
            print("[OK] network_anomalies table ready.")
            
            self.connection.commit()
            print("\n" + "="*50)
            print("[SUCCESS] Database initialized successfully!")
            print("="*50)
            print("\nTables created:")
            print("  ✓ file_hashes")
            print("  ✓ file_anomalies")
            print("  ✓ process_anomalies")
            print("  ✓ network_anomalies")
            print()
            return True
            
        except Error as e:
            print(f"[ERROR] Database initialization failed!")
            print(f"[ERROR] Error: {e}")
            return False
        except Exception as e:
            print(f"[ERROR] Unexpected error during initialization: {e}")
            return False
    
    def check_file(self, file_name, file_hash):
        """Check if file hash matches database, log anomaly if mismatch or new"""
        try:
            # Normalize file path (use forward slashes for consistency)
            file_name = file_name.replace('\\', '/')
            
            # Check if file exists in database using parameterized query
            query = "SELECT file_id, file_hash FROM file_hashes WHERE file_name = %s"
            self.cursor.execute(query, (file_name,))
            result = self.cursor.fetchone()
            
            if result:
                file_id, stored_hash = result
                if stored_hash != file_hash:
                    # Hash mismatch - log anomaly
                    insert_anomaly = """
                        INSERT INTO file_anomalies (file_id, level, description)
                        VALUES (%s, %s, %s)
                    """
                    description = f"File hash mismatch. Expected: {stored_hash[:16]}..., Found: {file_hash[:16]}..."
                    self.cursor.execute(insert_anomaly, (file_id, "HIGH", description))
                    
                    # Update hash
                    update_query = "UPDATE file_hashes SET file_hash = %s WHERE file_id = %s"
                    self.cursor.execute(update_query, (file_hash, file_id))
                    
                    self.connection.commit()
                    return 1  # Anomaly detected (hash mismatch)
                else:
                    return 0  # File OK
            else:
                # New file - add to database and log
                insert_file = "INSERT INTO file_hashes (file_name, file_hash) VALUES (%s, %s)"
                self.cursor.execute(insert_file, (file_name, file_hash))
                file_id = self.cursor.lastrowid
                
                insert_anomaly = """
                    INSERT INTO file_anomalies (file_id, level, description)
                    VALUES (%s, %s, %s)
                """
                self.cursor.execute(insert_anomaly, (file_id, "MEDIUM", "New file detected"))
                
                self.connection.commit()
                return 2  # New file
                
        except Error as e:
            print(f"[ERROR] File check failed: {e}")
            print(f"[ERROR] File: {file_name}")
            return -1
        except Exception as e:
            print(f"[ERROR] Unexpected error in check_file: {e}")
            return -1
    
    def log_process(self, process_name, pid, level, action, description):
        """Log suspicious process anomaly"""
        try:
            query = """
                INSERT INTO process_anomalies (process_name, pid, level, action, description)
                VALUES (%s, %s, %s, %s, %s)
            """
            self.cursor.execute(query, (process_name, int(pid), level, action, description))
            self.connection.commit()
            return 0
        except Error as e:
            print(f"[ERROR] Process log failed: {e}")
            return -1
        except Exception as e:
            print(f"[ERROR] Unexpected error in log_process: {e}")
            return -1
    
    def log_network(self, domain, ip, level, action, description):
        """Log network anomaly"""
        try:
            query = """
                INSERT INTO network_anomalies (domain, ip, level, action, description)
                VALUES (%s, %s, %s, %s, %s)
            """
            self.cursor.execute(query, (domain, ip, level, action, description))
            self.connection.commit()
            return 0
        except Error as e:
            print(f"[ERROR] Network log failed: {e}")
            return -1
        except Exception as e:
            print(f"[ERROR] Unexpected error in log_network: {e}")
            return -1
    
    def view_table(self, table_name):
        """Display table contents"""
        try:
            # Validate table name to prevent SQL injection
            valid_tables = ['file_hashes', 'file_anomalies', 'process_anomalies', 'network_anomalies']
            if table_name not in valid_tables:
                print(f"[ERROR] Invalid table name: {table_name}")
                print(f"[INFO] Valid tables: {', '.join(valid_tables)}")
                return -1
            
            query = f"SELECT * FROM {table_name}"
            self.cursor.execute(query)
            rows = self.cursor.fetchall()
            
            # Get column names
            column_names = [desc[0] for desc in self.cursor.description]
            
            print(f"\n{'='*100}")
            print(f"Table: {table_name}")
            print(f"{'='*100}")
            
            # Print header
            header = " | ".join([f"{col:20}" for col in column_names])
            print(header)
            print("-" * len(header))
            
            # Print rows
            if rows:
                for row in rows:
                    row_str = " | ".join([f"{str(val)[:20]:20}" for val in row])
                    print(row_str)
                print(f"\nTotal records: {len(rows)}")
            else:
                print("No records found.")
            
            print(f"{'='*100}\n")
            return 0
            
        except Error as e:
            print(f"[ERROR] View table failed: {e}")
            return -1
        except Exception as e:
            print(f"[ERROR] Unexpected error in view_table: {e}")
            return -1
    
    def export_table(self, table_name, export_dir):
        """Export table to CSV file"""
        try:
            # Validate table name
            valid_tables = ['file_hashes', 'file_anomalies', 'process_anomalies', 'network_anomalies']
            if table_name not in valid_tables:
                print(f"[ERROR] Invalid table name: {table_name}")
                return -1
            
            query = f"SELECT * FROM {table_name}"
            self.cursor.execute(query)
            rows = self.cursor.fetchall()
            
            # Get column names
            column_names = [desc[0] for desc in self.cursor.description]
            
            # Create export directory if not exists
            os.makedirs(export_dir, exist_ok=True)
            
            # Generate filename with timestamp
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = os.path.join(export_dir, f"{table_name}_{timestamp}.csv")
            
            # Write to CSV
            with open(filename, 'w', newline='', encoding='utf-8') as csvfile:
                writer = csv.writer(csvfile)
                writer.writerow(column_names)
                writer.writerows(rows)
            
            print(f"[SUCCESS] Exported {len(rows)} records to: {filename}")
            return 0
            
        except Error as e:
            print(f"[ERROR] Export failed: {e}")
            return -1
        except Exception as e:
            print(f"[ERROR] File write failed: {e}")
            return -1

def print_usage():
    """Print usage information"""
    print("\nUsage: python database_handler.py <command> [args...]")
    print("\nCommands:")
    print("  init_db                                           - Initialize database and tables")
    print("  check_file <file_name> <file_hash>                - Check file hash against database")
    print("  log_process <name> <pid> <level> <action> <desc>  - Log process anomaly")
    print("  log_network <domain> <ip> <level> <action> <desc> - Log network anomaly")
    print("  view_table <table_name>                           - View table contents")
    print("  export_table <table_name> <export_dir>            - Export table to CSV")
    print("\nExamples:")
    print("  python database_handler.py init_db")
    print("  python database_handler.py check_file \"test.txt\" \"abc123...\"")
    print("  python database_handler.py view_table file_anomalies")
    print("  python database_handler.py export_table process_anomalies \"D:\\exports\"")
    print()

def main():
    if len(sys.argv) < 2:
        print_usage()
        sys.exit(1)
    
    command = sys.argv[1]
    db = DatabaseHandler()
    
    try:
        if command == "init_db":
            if db.init_database():
                db.disconnect()
                sys.exit(0)
            else:
                db.disconnect()
                sys.exit(1)
        
        # Connect to database for other operations
        if not db.connect():
            print("\n[ERROR] Cannot proceed without database connection.")
            print("[INFO] Please run 'python database_handler.py init_db' first")
            sys.exit(1)
        
        if command == "check_file":
            if len(sys.argv) != 4:
                print("[ERROR] Usage: check_file <file_name> <file_hash>")
                db.disconnect()
                sys.exit(1)
            result = db.check_file(sys.argv[2], sys.argv[3])
            db.disconnect()
            sys.exit(result if result >= 0 else 1)
        
        elif command == "log_process":
            if len(sys.argv) != 7:
                print("[ERROR] Usage: log_process <name> <pid> <level> <action> <desc>")
                db.disconnect()
                sys.exit(1)
            result = db.log_process(sys.argv[2], sys.argv[3], sys.argv[4], 
                                   sys.argv[5], sys.argv[6])
            db.disconnect()
            sys.exit(0 if result == 0 else 1)
        
        elif command == "log_network":
            if len(sys.argv) != 7:
                print("[ERROR] Usage: log_network <domain> <ip> <level> <action> <desc>")
                db.disconnect()
                sys.exit(1)
            result = db.log_network(sys.argv[2], sys.argv[3], sys.argv[4], 
                                   sys.argv[5], sys.argv[6])
            db.disconnect()
            sys.exit(0 if result == 0 else 1)
        
        elif command == "view_table":
            if len(sys.argv) != 3:
                print("[ERROR] Usage: view_table <table_name>")
                db.disconnect()
                sys.exit(1)
            result = db.view_table(sys.argv[2])
            db.disconnect()
            sys.exit(0 if result == 0 else 1)
        
        elif command == "export_table":
            if len(sys.argv) != 4:
                print("[ERROR] Usage: export_table <table_name> <export_dir>")
                db.disconnect()
                sys.exit(1)
            result = db.export_table(sys.argv[2], sys.argv[3])
            db.disconnect()
            sys.exit(0 if result == 0 else 1)
        
        else:
            print(f"[ERROR] Unknown command: {command}")
            print_usage()
            db.disconnect()
            sys.exit(1)
    
    except KeyboardInterrupt:
        print("\n[INFO] Operation cancelled by user.")
        db.disconnect()
        sys.exit(1)
    except Exception as e:
        print(f"[ERROR] Unexpected error: {e}")
        import traceback
        traceback.print_exc()
        db.disconnect()
        sys.exit(1)

if __name__ == "__main__":
    main()