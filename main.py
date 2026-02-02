import os
from datetime import datetime, timedelta, timezone
from typing import Optional
from bson import ObjectId
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Depends
from fastapi.security import OAuth2PasswordBearer
from jose import jwt, JWTError
from motor.motor_asyncio import AsyncIOMotorClient
from passlib.context import CryptContext
from pydantic import BaseModel
from fastapi.middleware.cors import CORSMiddleware

load_dotenv()

MONGO_URI = os.getenv("MONGO_URI", "")
DB_NAME = os.getenv("MONGO_DB", "taskboard")
JWT_SECRET = os.getenv("JWT_SECRET", "change_me")

if not MONGO_URI:
    raise RuntimeError("No Mango URI, put it in .env")

client = AsyncIOMotorClient(MONGO_URI)
db = client[DB_NAME]

users = db["users"]
projects = db["projects"]
tasks = db["tasks"]

pwd = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2 = OAuth2PasswordBearer(tokenUrl="/api/auth/login")

app = FastAPI(title="TaskBoard API", version="1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def now():
    return datetime.now(timezone.utc)


def token_create(user_id: str) -> str:
    payload = {"sub": user_id, "exp": now() + timedelta(minutes=60)}
    return jwt.encode(payload, JWT_SECRET, algorithm="HS256")


def token_read(token: str) -> str:
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
        user_id = payload.get("sub")
        if not user_id:
            raise HTTPException(status_code=401, detail="Bad token")
        return user_id
    except JWTError:
        raise HTTPException(status_code=401, detail="Bad token")


async def current_user(token: str = Depends(oauth2)) -> dict:
    user_id = token_read(token)
    u = await users.find_one({"_id": ObjectId(user_id)})
    if not u:
        raise HTTPException(status_code=401, detail="User not found")
    u["_id"] = str(u["_id"])
    return u


async def require_member(project_id: str, user_id: str):
    p = await projects.find_one({"_id": ObjectId(project_id)})
    if not p:
        raise HTTPException(status_code=404, detail="Project not found")
    if user_id not in p.get("memberIds", []):
        raise HTTPException(status_code=403, detail="Not a member")
    return p


class RegisterIn(BaseModel):
    email: str
    name: str
    password: str


class LoginIn(BaseModel):
    email: str
    password: str


class ProjectIn(BaseModel):
    name: str


class TaskIn(BaseModel):
    title: str
    description: str = ""
    priority: int = 3
    dueDate: Optional[datetime] = None


class TaskEdit(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    status: Optional[str] = None
    priority: Optional[int] = None
    dueDate: Optional[datetime] = None


class CommentIn(BaseModel):
    text: str


@app.on_event("startup")
async def startup():
    await users.create_index("email", unique=True)
    await tasks.create_index([("projectId", 1), ("status", 1), ("dueDate", 1)])
    await projects.create_index([("memberIds", 1)])


@app.post("/api/auth/register")
async def register(body: RegisterIn):
    email = body.email.lower().strip()
    if await users.find_one({"email": email}):
        raise HTTPException(status_code=409, detail="Email used")

    doc = {
        "email": email,
        "name": body.name.strip(),
        "passwordHash": pwd.hash(body.password),
        "createdAt": now(),
    }
    res = await users.insert_one(doc)
    return {"access_token": token_create(str(res.inserted_id)), "token_type": "bearer"}


@app.post("/api/auth/login")
async def login(body: LoginIn):
    email = body.email.lower().strip()
    u = await users.find_one({"email": email})
    if not u:
        raise HTTPException(status_code=401, detail="Wrong email or password")
    if not pwd.verify(body.password, u["passwordHash"]):
        raise HTTPException(status_code=401, detail="Wrong email or password")

    return {"access_token": token_create(str(u["_id"])), "token_type": "bearer"}


@app.post("/api/projects")
async def project_create(body: ProjectIn, u=Depends(current_user)):
    doc = {
        "name": body.name.strip(),
        "ownerId": u["_id"],
        "memberIds": [u["_id"]],
        "createdAt": now(),
    }
    res = await projects.insert_one(doc)
    return {"_id": str(res.inserted_id)}


@app.get("/api/projects")
async def project_list(u=Depends(current_user)):
    out = []
    cur = projects.find({"memberIds": u["_id"]}).sort("createdAt", -1)
    async for p in cur:
        p["_id"] = str(p["_id"])
        out.append(p)
    return out


@app.delete("/api/projects/{project_id}")
async def project_delete(project_id: str, u=Depends(current_user)):
    p = await projects.find_one({"_id": ObjectId(project_id)})
    if not p:
        raise HTTPException(status_code=404, detail="There is no such a project")
    if p["ownerId"] != u["_id"]:
        raise HTTPException(status_code=403, detail="Only owner can delete, you re not")

    await tasks.delete_many({"projectId": project_id})
    await projects.delete_one({"_id": ObjectId(project_id)})
    return {"ok": True}


@app.post("/api/projects/{project_id}/tasks")
async def task_create(project_id: str, body: TaskIn, u=Depends(current_user)):
    await require_member(project_id, u["_id"])
    doc = {
        "projectId": project_id,
        "title": body.title.strip(),
        "description": body.description,
        "status": "todo",
        "priority": body.priority,
        "dueDate": body.dueDate,
        "comments": [],
        "createdAt": now(),
        "updatedAt": now(),
    }
    res = await tasks.insert_one(doc)
    return {"_id": str(res.inserted_id)}


@app.get("/api/projects/{project_id}/tasks")
async def task_list(project_id: str, u=Depends(current_user), status: Optional[str] = None):
    await require_member(project_id, u["_id"])
    q = {"projectId": project_id}
    if status:
        q["status"] = status

    out = []
    cur = tasks.find(q).sort("createdAt", -1)
    async for t in cur:
        t["_id"] = str(t["_id"])
        out.append(t)
    return out


@app.patch("/api/tasks/{task_id}")
async def task_update(task_id: str, body: TaskEdit, u=Depends(current_user)):
    t = await tasks.find_one({"_id": ObjectId(task_id)})
    if not t:
        raise HTTPException(status_code=404, detail="Task not found")
    await require_member(t["projectId"], u["_id"])

    data = body.model_dump(exclude_none=True)
    data["updatedAt"] = now()

    upd = {"$set": data}
    await tasks.update_one({"_id": ObjectId(task_id)}, upd)
    return {"ok": True}


@app.post("/api/tasks/{task_id}/comments")
async def comment_add(task_id: str, body: CommentIn, u=Depends(current_user)):
    t = await tasks.find_one({"_id": ObjectId(task_id)})
    if not t:
        raise HTTPException(status_code=404, detail="Task not found")
    await require_member(t["projectId"], u["_id"])

    c = {"_id": str(ObjectId()), "userId": u["_id"], "text": body.text, "createdAt": now()}
    await tasks.update_one(
        {"_id": ObjectId(task_id)},
        {"$push": {"comments": c}, "$set": {"updatedAt": now()}},
    )
    return {"commentId": c["_id"]}


@app.delete("/api/tasks/{task_id}/comments/{comment_id}")
async def comment_delete(task_id: str, comment_id: str, u=Depends(current_user)):
    t = await tasks.find_one({"_id": ObjectId(task_id)})
    if not t:
        raise HTTPException(status_code=404, detail="Task not found")
    await require_member(t["projectId"], u["_id"])

    await tasks.update_one(
        {"_id": ObjectId(task_id)},
        {"$pull": {"comments": {"_id": comment_id}}, "$set": {"updatedAt": now()}},
    )
    return {"ok": True}


@app.get("/api/projects/{project_id}/analytics")
async def analytics(project_id: str, u=Depends(current_user)):
    await require_member(project_id, u["_id"])

    pipeline = [
        {"$match": {"projectId": project_id}},
        {
            "$facet": {
                "byStatus": [
                    {"$group": {"_id": "$status", "count": {"$sum": 1}}},
                    {"$sort": {"count": -1}},
                ],
                "overdue": [
                    {"$match": {"dueDate": {"$lt": now()}, "status": {"$ne": "done"}}},
                    {"$count": "count"},
                ],
            }
        },
    ]

    res = await tasks.aggregate(pipeline).to_list(length=1)
    data = res[0] if res else {"byStatus": [], "overdue": []}
    overdue = data["overdue"][0]["count"] if data["overdue"] else 0

    return {"tasksByStatus": data["byStatus"], "overdueCount": overdue}

