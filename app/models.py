from datetime import datetime, timezone
from sqlalchemy import String, Text, DateTime, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.db import Base

def now(): return datetime.now(timezone.utc)
class User(Base):
    __tablename__='users'
    id: Mapped[int]=mapped_column(primary_key=True)
    username: Mapped[str]=mapped_column(String(80), unique=True, index=True)
    password_hash: Mapped[str]=mapped_column(String(256))
    cases: Mapped[list['Case']]=relationship(back_populates='owner')
class Case(Base):
    __tablename__='cases'
    id: Mapped[int]=mapped_column(primary_key=True)
    owner_id: Mapped[int]=mapped_column(ForeignKey('users.id'), index=True)
    title: Mapped[str]=mapped_column(String(180))
    reference: Mapped[str]=mapped_column(String(100), default='')
    purpose: Mapped[str]=mapped_column(Text, default='')
    status: Mapped[str]=mapped_column(String(30), default='Open')
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True), default=now)
    owner: Mapped['User']=relationship(back_populates='cases')
    scans: Mapped[list['Scan']]=relationship(back_populates='case', cascade='all, delete-orphan')
    evidence: Mapped[list['Evidence']]=relationship(back_populates='case', cascade='all, delete-orphan')
class Scan(Base):
    __tablename__='scans'
    id: Mapped[int]=mapped_column(primary_key=True)
    case_id: Mapped[int]=mapped_column(ForeignKey('cases.id'), index=True)
    target_type: Mapped[str]=mapped_column(String(20))
    target_value: Mapped[str]=mapped_column(String(254))
    result_json: Mapped[str]=mapped_column(Text)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True), default=now)
    case: Mapped['Case']=relationship(back_populates='scans')
class Evidence(Base):
    __tablename__='evidence'
    id: Mapped[int]=mapped_column(primary_key=True)
    case_id: Mapped[int]=mapped_column(ForeignKey('cases.id'), index=True)
    title: Mapped[str]=mapped_column(String(180))
    url: Mapped[str]=mapped_column(String(1000), default='')
    note: Mapped[str]=mapped_column(Text, default='')
    source_type: Mapped[str]=mapped_column(String(40), default='Public web')
    confidence: Mapped[str]=mapped_column(String(30), default='Unassessed')
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True), default=now)
    case: Mapped['Case']=relationship(back_populates='evidence')
