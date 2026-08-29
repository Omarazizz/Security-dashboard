import os
from sqlalchemy import (
    create_engine,
    MetaData,
    Table,
    Column,
    Integer,
    String,
    Text,
    DateTime,
    Float,
    Boolean,
    JSON,
    ForeignKey,
    Index,
    func
)

DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql://postgres:123456@localhost:5432/security_dashboard"
)

engine = create_engine(DATABASE_URL, pool_pre_ping=True)
metadata = MetaData()

logs = Table(
    "logs",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("timestamp", DateTime(timezone=True), nullable=False, index=True),
    Column("source_ip", String(45), nullable=False, index=True),
    Column("destination_ip", String(45), nullable=True),
    Column("event_type", String(50), nullable=False, index=True),
    Column("severity", String(20), nullable=False, index=True),
    Column("raw_message", Text, nullable=False),
    Column("parsed_data", JSON, nullable=True),
    Column("created_at", DateTime(timezone=True), server_default=func.now()),
    Index("idx_logs_timestamp_source_ip", "timestamp", "source_ip"),
    Index("idx_logs_event_type_timestamp", "event_type", "timestamp")
)

threat_alerts = Table(
    "threat_alerts",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("log_id", Integer, ForeignKey("logs.id", ondelete="CASCADE"), nullable=True),
    Column("threat_type", String(100), nullable=False),
    Column("threat_score", Float, nullable=False),
    Column("severity", String(20), nullable=False, index=True),
    Column("description", Text, nullable=False),
    Column("is_resolved", Boolean, default=False, nullable=False, index=True),
    Column("created_at", DateTime(timezone=True), server_default=func.now()),
    Index("idx_threats_created_severity", "created_at", "severity")
)

ip_blacklist = Table(
    "ip_blacklist",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("ip_address", String(45), unique=True, nullable=False, index=True),
    Column("reason", Text, nullable=True),
    Column("added_at", DateTime(timezone=True), server_default=func.now())
)

def init_db():
    metadata.create_all(engine)

def get_db():
    connection = engine.connect()
    try:
        yield connection
    finally:
        connection.close()
