# Rust + Axum + Diesel JWT Test

Just testing out Axum - JWT token authentication using short lived jwt tokens and long lived refresh tokens. The refresh tokens are saved in private cookies and the database.
The cookie settings are not final to prevent CSRF - [I moved to codeberg where I fixed some expiration and security issues](https://codeberg.org/krisdigital/Digime).

## Create a user

```
curl -i --json '{"email": "you@example.de", "password": "123456"}' http://localhost:3000/users

HTTP/1.1 200 OK
content-type: application/json
set-cookie: secret=rvtvu%2FLFTb4msw0JcOnQB8Tfn2JtaqcWjyBkow6AFsFwXwAI14ki1UhonADlIJRdKnAk8ADmSv2EnUm1g5uHJ9ooLbhAHJU%3D
content-length: 202
date: Tue, 02 Dec 2025 15:44:56 GMT

{"access_token":"abc.....def","token_type":"Bearer"}
```

## Login

```
curl -i --json '{"email": "you@example.de", "password": "123456"}' http://localhost:3000/auth/login 
HTTP/1.1 200 OK
content-type: application/json
set-cookie: secret=vQKFwcmJ3ChvLoi5+1ZFGHzuH%2FJflISDHKsjZa0HQV5k2qsfVq%2FwOqQhb+7mbWBrt2NipMPo+gGsnoo1jjGcrXOdGgxQvDw%3D
content-length: 202
date: Tue, 02 Dec 2025 14:40:16 GMT

{"access_token":"abc....def","token_type":"Bearer"}
```

## Get new jwt token

```
curl -X POST -i -b "secret=mrLhuWuTjapHYg2qRrOZ%2FllnxPjVxsjCZMV3Kl29lrGulHTr1x+y3cM+cmDLMcYVXDXEMoatz5mFGixFY5EViF9qdpRzYkU%3D" http://localhost:3000/auth/refresh
HTTP/1.1 200 OK
content-type: application/json
set-cookie: secret=w%2Fg7NxB5CgQOF3SGVVOLgbfNmYBB+qbZjYtD8nFuFxZGV6MXBgdnxgcGIYXOixOH9lbWxjy1JYMpuAto1d4+sWIly2wVIxU%3D
content-length: 202
date: Tue, 02 Dec 2025 13:18:18 GMT

{"access_token":"abc....def","token_type":"Bearer"}
```
