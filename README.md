# rust-axum-jwt

Reference where I learned.
- https://blog.logrocket.com/using-rust-axum-build-jwt-authentication-api/
- https://github.com/ezesundayeze/axum--auth 

## Summary

There are 2 endpoints

1. `POST /signin` This endpoint receives a request body containing email and password. It then queries the database for the email. If the email exists, it verifies the provided password against the hashed password stored in the database. If everything is valid, it generates a JWT token for the user; otherwise, it returns a 401 Unauthorized error.

2. `GET /protected` In this endpoint, there is a middleware layer that verifies the JWT token before accessing the resource. The middleware first checks whether the request header contains an Authorization key. If it does not, it returns a 403 Forbidden error. If it does, the middleware attempts to decode the JWT token from the Authorization header. If decoding fails, it returns a 401 Unauthorized error. If decoding succeeds, it extracts the email from the token and queries the database. If the email exists, the request is allowed to proceed to the route and access the resource with the data from the JWT token.