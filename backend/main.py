from fastapi import FastAPI, HTTPException, Depends, Request, Response
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, Field
from typing import Optional, List
from uuid import uuid4
import logging
from logging.handlers import RotatingFileHandler
from datetime import datetime
import os


from sqlalchemy import create_engine, Column, Integer, String, Boolean, ForeignKey, select
from sqlalchemy.orm import declarative_base, sessionmaker, relationship, Session
from passlib.hash import bcrypt


# ============================
# Config
# ============================
DATABASE_URL = "sqlite:///./app.db"
# Allow both frontend and backend origins for development
ALLOWED_ORIGINS = [
    "http://localhost:3000",  # Default React frontend port
    "http://localhost:8000",  # Backend port
    "http://127.0.0.1:3000",  # Alternative localhost
    "http://127.0.0.1:8000"   # Alternative backend URL
]


# ============================
# Logging to backend/app.log
# ============================
logger = logging.getLogger("app")
logger.setLevel(logging.INFO)

# Create logs directory if it doesn't exist
os.makedirs("logs", exist_ok=True)

# Configure file handler
handler = RotatingFileHandler(
    "logs/app.log", 
    maxBytes=1_000_000, 
    backupCount=2,
    encoding='utf-8'
)
handler.setLevel(logging.INFO)
fmt = logging.Formatter("%(asctime)s | %(levelname)s | %(message)s")
handler.setFormatter(fmt)

# Remove any existing handlers
for h in logger.handlers[:]:
    logger.removeHandler(h)
    h.close()

# Add new handler
logger.addHandler(handler)

# Also log to console
console_handler = logging.StreamHandler()
console_handler.setLevel(logging.INFO)
console_handler.setFormatter(fmt)
logger.addHandler(console_handler)

logger.info("Logging configured successfully")


# ============================
# DB Setup
# ============================
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(50), unique=True, index=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    todos = relationship("Todo", back_populates="owner", cascade="all,delete-orphan")


class Todo(Base):
    __tablename__ = "todos"
    id = Column(Integer, primary_key=True, index=True)
    text = Column(String(255), nullable=False)
    completed = Column(Boolean, default=False)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    owner = relationship("User", back_populates="todos")


Base.metadata.create_all(bind=engine)


# ============================
# Security (Mock token store)
# ============================
# NOTE: Using in-memory token store to satisfy "mock JWT or token" requirement.
# In production, use JWTs or a persistent session store.
security = HTTPBearer()
TOKENS: dict[str, int] = {}


# ============================
# Schemas
# ============================
class RegisterIn(BaseModel):
    username: str = Field(min_length=3, max_length=50)
    password: str = Field(min_length=6, max_length=100)


class LoginIn(BaseModel):
    username: str
    password: str

class Token(BaseModel):
    access_token: str
    token_type: str

class TodoIn(BaseModel):
    text: str
    completed: bool = False


# ============================
# Database Dependency
# ============================
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


async def get_current_user(
    request: Request = None,
    credentials: HTTPAuthorizationCredentials = None,
    db: Session = Depends(get_db)
):
    # Try to get credentials from the request if not provided
    if not credentials:
        auth_header = request.headers.get("Authorization")
        if not auth_header or not auth_header.startswith("Bearer "):
            logger.error("No Bearer token found in Authorization header")
            raise HTTPException(
                status_code=401,
                detail="Not authenticated",
                headers={"WWW-Authenticate": "Bearer"},
            )
        token = auth_header.split(" ")[1]
    else:
        token = credentials.credentials
    
    logger.info(f"Token received: {token}")
    logger.info(f"Valid tokens in store: {TOKENS}")
    
    if not token or token not in TOKENS:
        logger.error(f"Invalid or missing token")
        raise HTTPException(
            status_code=401,
            detail="Invalid token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    user_id = TOKENS.get(token)
    if not user_id:
        logger.error(f"No user_id found for token")
        raise HTTPException(status_code=401, detail="Invalid token")
    
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        logger.error(f"User ID {user_id} not found in database")
        raise HTTPException(status_code=404, detail="User not found")
    
    logger.info(f"Successfully authenticated user: {user.username}")
    return user


# ============================
# FastAPI App
# ============================
app = FastAPI()

# CORS Middleware with detailed logging
@app.middleware("http")
async def log_requests(request: Request, call_next):
    logger.info(f"Incoming request: {request.method} {request.url}")
    logger.info(f"Headers: {dict(request.headers)}")
    
    response = await call_next(request)
    
    logger.info(f"Response status: {response.status_code}")
    logger.info(f"Response headers: {dict(response.headers)}")
    return response

# CORS Middleware - Allow all origins for development
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Allow all origins for development
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["*"],
    max_age=600  # Cache preflight requests for 10 minutes
)

# Add CORS headers to all responses
@app.middleware("http")
async def add_cors_header(request: Request, call_next):
    response = await call_next(request)
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
    response.headers["Access-Control-Allow-Headers"] = "*"
    return response

# ============================
# API Endpoints
# ============================
@app.post("/api/register", response_model=Token)
def register(user: RegisterIn, db: Session = Depends(get_db)):
    # Check if username already exists
    if db.query(User).filter(User.username == user.username).first():
        raise HTTPException(status_code=400, detail="Username already registered")
    
    # Hash password and create user
    hashed_password = bcrypt.hash(user.password)
    db_user = User(username=user.username, password_hash=hashed_password)
    db.add(db_user)
    db.commit()
    db.refresh(db_user)
    
    # Generate token
    token = str(uuid4())
    TOKENS[token] = db_user.id
    
    logger.info(f"User {user.username} registered successfully")
    return {"access_token": token, "token_type": "bearer"}


@app.post("/api/login", response_model=Token)
async def login(user: LoginIn, request: Request, db: Session = Depends(get_db)):
    logger.info(f"Login attempt for user: {user.username}")
    logger.info(f"Request headers: {dict(request.headers)}")
    
    db_user = db.query(User).filter(User.username == user.username).first()
    if not db_user:
        logger.error(f"Login failed: User {user.username} not found")
        raise HTTPException(status_code=400, detail="Incorrect username or password")
    
    if not bcrypt.verify(user.password, db_user.password_hash):
        logger.error(f"Login failed: Invalid password for user {user.username}")
        raise HTTPException(status_code=400, detail="Incorrect username or password")
    
    # Generate token and store it
    token = str(uuid4())
    TOKENS[token] = db_user.id
    
    logger.info(f"User {user.username} logged in successfully")
    logger.info(f"Generated token: {token} for user_id: {db_user.id}")
    logger.info(f"Current tokens in store: {TOKENS}")
    
    # Return token in both the response body and as a cookie
    response = JSONResponse(
        content={"access_token": token, "token_type": "bearer"},
        status_code=200
    )
    response.set_cookie(
        key="access_token",
        value=f"Bearer {token}",
        httponly=True,
        max_age=1800,
        expires=1800
    )
    
    return response


@app.get("/api/todos", response_model=List[TodoIn])
def get_todos(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    todos = db.query(Todo).filter(Todo.user_id == current_user.id).all()
    logger.info(f"Retrieved {len(todos)} todos for user {current_user.username}")
    return todos


@app.post("/api/todos", response_model=TodoIn, status_code=201)
def create_todo(
    todo: TodoIn,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    db_todo = Todo(
        text=todo.text,
        completed=todo.completed,
        user_id=current_user.id
    )
    db.add(db_todo)
    db.commit()
    db.refresh(db_todo)
    
    logger.info(f"Created todo for user {current_user.username}: {todo.text}")
    return db_todo


@app.put("/api/todos/{todo_id}", response_model=TodoIn)
def update_todo(
    todo_id: int,
    todo: TodoIn,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    db_todo = db.query(Todo).filter(
        Todo.id == todo_id,
        Todo.user_id == current_user.id
    ).first()
    
    if not db_todo:
        raise HTTPException(status_code=404, detail="Todo not found")
    
    db_todo.text = todo.text
    db_todo.completed = todo.completed
    db.commit()
    db.refresh(db_todo)
    
    logger.info(f"Updated todo {todo_id} for user {current_user.username}")
    return db_todo


@app.delete("/api/todos/{todo_id}", status_code=204)
def delete_todo(
    todo_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    db_todo = db.query(Todo).filter(
        Todo.id == todo_id,
        Todo.user_id == current_user.id
    ).first()
    
    if not db_todo:
        raise HTTPException(status_code=404, detail="Todo not found")
    
    db.delete(db_todo)
    db.commit()
    
    logger.info(f"Deleted todo {todo_id} for user {current_user.username}")
    return None


if __name__ == "__main__":
    import uvicorn
    logger.info("Starting FastAPI server...")
    uvicorn.run(app, host="0.0.0.0", port=8000)