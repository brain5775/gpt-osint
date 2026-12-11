import os
from pathlib import Path
from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker
BASE = Path(__file__).resolve().parent.parent
(BASE / 'data').mkdir(exist_ok=True)
URL = os.getenv('DATABASE_URL', f"sqlite:///{(BASE / 'data' / 'osint_v3.db').as_posix()}")
engine = create_engine(URL, connect_args={'check_same_thread': False} if URL.startswith('sqlite') else {}, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
class Base(DeclarativeBase): pass
def get_db():
    db = SessionLocal()
    try: yield db
    finally: db.close()
