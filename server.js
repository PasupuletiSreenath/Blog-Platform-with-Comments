
const express=require("express");
const sqlite3=require("sqlite3").verbose();
const bcrypt=require("bcrypt");
const jwt=require("jsonwebtoken");
const app=express(); app.use(express.json()); app.use(express.static("public"));
const db=new sqlite3.Database("blog.db");
const SECRET="demo_secret";
db.serialize(()=>{
 db.run("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE,password TEXT)");
 db.run("CREATE TABLE IF NOT EXISTS posts(id INTEGER PRIMARY KEY,title TEXT,content TEXT,author TEXT)");
 db.run("CREATE TABLE IF NOT EXISTS comments(id INTEGER PRIMARY KEY,postId INTEGER,user TEXT,text TEXT)");
});
function auth(req,res,next){
 const h=req.headers.authorization||""; const t=h.split(" ")[1];
 try{req.user=jwt.verify(t,SECRET); next();}catch{res.sendStatus(401);}
}
app.post("/api/register",(req,res)=>{
 const {username,password}=req.body;
 bcrypt.hash(password,10,(e,hash)=>{
  db.run("INSERT INTO users(username,password) VALUES(?,?)",[username,hash],err=>{
    if(err) return res.status(400).json({error:"User exists"});
    res.json({message:"Registered"});
  });
 });
});
app.post("/api/login",(req,res)=>{
 const {username,password}=req.body;
 db.get("SELECT * FROM users WHERE username=?",[username],(e,row)=>{
  if(!row) return res.sendStatus(401);
  bcrypt.compare(password,row.password,(e,ok)=>{
    if(!ok) return res.sendStatus(401);
    res.json({token:jwt.sign({username},SECRET)});
  });
 });
});
app.get("/api/posts",(req,res)=>db.all("SELECT * FROM posts",(e,r)=>res.json(r)));
app.post("/api/posts",auth,(req,res)=>{
 const {title,content}=req.body;
 db.run("INSERT INTO posts(title,content,author) VALUES(?,?,?)",[title,content,req.user.username],()=>res.json({message:"Created"}));
});
app.put("/api/posts/:id",auth,(req,res)=>{
 db.run("UPDATE posts SET title=?,content=? WHERE id=?",[req.body.title,req.body.content,req.params.id],()=>res.json({message:"Updated"}));
});
app.delete("/api/posts/:id",auth,(req,res)=>{
 db.run("DELETE FROM posts WHERE id=?",[req.params.id],()=>res.json({message:"Deleted"}));
});
app.get("/api/comments/:postId",(req,res)=>{
 db.all("SELECT * FROM comments WHERE postId=?",[req.params.postId],(e,r)=>res.json(r));
});
app.post("/api/comments/:postId",auth,(req,res)=>{
 db.run("INSERT INTO comments(postId,user,text) VALUES(?,?,?)",[req.params.postId,req.user.username,req.body.text],()=>res.json({message:"Comment added"}));
});
app.listen(3000,()=>console.log("http://localhost:3000"));
