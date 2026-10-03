"""
Database Management Module.
Implements a thread-safe, high-performance SQLite layer with WAL mode 
and an asynchronous write queue to handle high-frequency network packets.
"""

import sqlite3
import queue
import threading
import time
import logging
import pandas as pd
from config import DB_FILE, DB_QUEUE_MAXSIZE, DB_FLUSH_INTERVAL

logger = logging.getLogger(__name__)


class DatabaseManager:
    _instance = None
    _lock = threading.Lock()

    def __new__(cls, db_path=DB_FILE):
        with cls._lock:
            if cls._instance is None:
                cls._instance = super(DatabaseManager, cls).__new__(cls)
                cls._instance._initialized = False
            return cls._instance

    def __init__(self, db_path=DB_FILE):
        if self._initialized:
            return
        self.db_path = db_path
        self.queue = queue.Queue(maxsize=DB_QUEUE_MAXSIZE)
        self.stop_event = threading.Event()
        self.init_db()

        # Start asynchronous DB Writer Thread
        self.writer_thread = threading.Thread(
            target=self._db_writer_worker, daemon=True, name="DBWriterThread"
        )
        self.writer_thread.start()
        self._initialized = True

    def _get_connection(self):
        """Creates a thread-isolated SQLite connection with timeout and WAL mode."""
        conn = sqlite3.connect(self.db_path, timeout=15.0)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.row_factory = sqlite3.Row
        return conn

    def init_db(self):
        """Initializes database schema and essential performance indexes."""
        conn = self._get_connection()
        try:
            with conn:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS packets (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp REAL NOT NULL,
                        formatted_time TEXT NOT NULL,
                        src_ip TEXT NOT NULL,
                        dst_ip TEXT NOT NULL,
                        src_port INTEGER,
                        dst_port INTEGER,
                        protocol TEXT NOT NULL,
                        length INTEGER NOT NULL,
                        tcp_flags TEXT,
                        payload_preview TEXT,
                        threat_level TEXT NOT NULL,
                        alert_tags TEXT
                    );
                """)
                # Indexes for instant dashboard filtering
                conn.execute("CREATE INDEX IF NOT EXISTS idx_timestamp ON packets(timestamp);")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_src_ip ON packets(src_ip);")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_dst_ip ON packets(dst_ip);")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_protocol ON packets(protocol);")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_threat ON packets(threat_level);")
        finally:
            conn.close()

    def enqueue_packet(self, packet_dict):
        """Thread-safe non-blocking enqueue for background sniffer."""
        try:
            self.queue.put_nowait(packet_dict)
        except queue.Full:
            logger.warning("DB Write Queue full! Dropping packet record to maintain performance.")

    def _db_writer_worker(self):
        """Worker thread that flushes queue items into SQLite in bulk batches."""
        batch = []
        last_flush = time.time()

        while not self.stop_event.is_set() or not self.queue.empty():
            try:
                packet = self.queue.get(timeout=0.2)
                batch.append(packet)
                self.queue.task_done()
            except queue.Empty:
                pass

            now = time.time()
            if batch and (len(batch) >= 100 or (now - last_flush) >= DB_FLUSH_INTERVAL):
                self._insert_batch(batch)
                batch = []
                last_flush = now

        if batch:
            self._insert_batch(batch)

    def _insert_batch(self, batch):
        """Performs atomic batch insertion using SQLite transaction."""
        conn = self._get_connection()
        try:
            with conn:
                conn.executemany("""
                    INSERT INTO packets (
                        timestamp, formatted_time, src_ip, dst_ip, src_port, dst_port,
                        protocol, length, tcp_flags, payload_preview, threat_level, alert_tags
                    ) VALUES (
                        :timestamp, :formatted_time, :src_ip, :dst_ip, :src_port, :dst_port,
                        :protocol, :length, :tcp_flags, :payload_preview, :threat_level, :alert_tags
                    );
                """, batch)
        except Exception as e:
            logger.error(f"Error in batch insertion: {e}")
        finally:
            conn.close()

    def get_packets(self, limit=100, offset=0, src_ip="", dst_ip="", protocol="ALL", threat_level="ALL", search=""):
        """Retrieves filtered packet logs for the live view table."""
        conn = self._get_connection()
        try:
            query = "SELECT * FROM packets WHERE 1=1"
            params = []

            if src_ip:
                query += " AND src_ip LIKE ?"
                params.append(f"%{src_ip}%")

            if dst_ip:
                query += " AND dst_ip LIKE ?"
                params.append(f"%{dst_ip}%")

            if protocol and protocol != "ALL":
                query += " AND protocol = ?"
                params.append(protocol)

            if threat_level and threat_level != "ALL":
                query += " AND threat_level = ?"
                params.append(threat_level)

            if search:
                query += " AND (src_ip LIKE ? OR dst_ip LIKE ? OR alert_tags LIKE ? OR payload_preview LIKE ?)"
                search_param = f"%{search}%"
                params.extend([search_param, search_param, search_param, search_param])

            query += " ORDER BY id DESC LIMIT ? OFFSET ?"
            params.extend([limit, offset])

            cursor = conn.cursor()
            cursor.execute(query, params)
            rows = cursor.fetchall()
            return [dict(row) for row in rows]
        finally:
            conn.close()

    def get_summary_stats(self):
        """Returns key network metrics for dashboard summary cards."""
        conn = self._get_connection()
        try:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT 
                    COUNT(*) as total_packets,
                    COALESCE(SUM(length), 0) as total_bytes,
                    COUNT(DISTINCT src_ip) as unique_src_ips,
                    COUNT(DISTINCT dst_ip) as unique_dst_ips,
                    SUM(CASE WHEN threat_level != 'NONE' THEN 1 ELSE 0 END) as total_alerts
                FROM packets;
            """)
            row = cursor.fetchone()
            return dict(row) if row else {
                "total_packets": 0, "total_bytes": 0, "unique_src_ips": 0, "unique_dst_ips": 0, "total_alerts": 0
            }
        finally:
            conn.close()

    def get_bandwidth_time_series(self, interval_sec=5):
        """Retrieves aggregated bandwidth (bytes and packets) over time buckets."""
        conn = self._get_connection()
        try:
            query = f"""
                SELECT 
                    CAST(timestamp / {interval_sec} AS INT) * {interval_sec} as time_bucket,
                    strftime('%H:%M:%S', datetime(timestamp, 'unixepoch', 'localtime')) as formatted_bucket,
                    SUM(length) as bytes_transferred,
                    COUNT(*) as packet_count
                FROM packets
                GROUP BY time_bucket
                ORDER BY time_bucket ASC
                LIMIT 100;
            """
            return pd.read_sql_query(query, conn)
        finally:
            conn.close()

    def get_protocol_distribution(self):
        """Calculates breakdown of traffic by network protocol."""
        conn = self._get_connection()
        try:
            query = "SELECT protocol, COUNT(*) as count, SUM(length) as total_bytes FROM packets GROUP BY protocol ORDER BY count DESC;"
            return pd.read_sql_query(query, conn)
        finally:
            conn.close()

    def get_top_talkers(self, limit=10):
        """Finds top bandwidth consumer source IP addresses."""
        conn = self._get_connection()
        try:
            query = """
                SELECT src_ip, COUNT(*) as packet_count, SUM(length) as total_bytes
                FROM packets
                GROUP BY src_ip
                ORDER BY total_bytes DESC
                LIMIT ?;
            """
            return pd.read_sql_query(query, conn, params=(limit,))
        finally:
            conn.close()

    def get_top_ports(self, limit=10):
        """Returns top target destination ports."""
        conn = self._get_connection()
        try:
            query = """
                SELECT dst_port, COUNT(*) as frequency
                FROM packets
                WHERE dst_port IS NOT NULL
                GROUP BY dst_port
                ORDER BY frequency DESC
                LIMIT ?;
            """
            return pd.read_sql_query(query, conn, params=(limit,))
        finally:
            conn.close()

    def get_alerts(self, limit=50):
        """Fetches security threat alerts ranked by severity."""
        conn = self._get_connection()
        try:
            query = """
                SELECT id, formatted_time, src_ip, dst_ip, src_port, dst_port, protocol, threat_level, alert_tags
                FROM packets
                WHERE threat_level != 'NONE'
                ORDER BY id DESC
                LIMIT ?;
            """
            cursor = conn.cursor()
            cursor.execute(query, (limit,))
            return [dict(r) for r in cursor.fetchall()]
        finally:
            conn.close()

    def clear_database(self):
        """Clears all packet records from SQLite database."""
        conn = self._get_connection()
        try:
            with conn:
                conn.execute("DELETE FROM packets;")
            conn.execute("VACUUM;")
        finally:
            conn.close()

    def export_to_dataframe(self, limit=5000):
        """Exports dataset into Pandas DataFrame for CSV/JSON export."""
        conn = self._get_connection()
        try:
            query = "SELECT * FROM packets ORDER BY id DESC LIMIT ?;"
            return pd.read_sql_query(query, conn, params=(limit,))
        finally:
            conn.close()

    def shutdown(self):
        """Gracefully stops database worker thread."""
        self.stop_event.set()
        if self.writer_thread.is_alive():
            self.writer_thread.join(timeout=2.0)
