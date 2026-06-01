# Security Standards and Vulnerability Prevention

## SQL Injection Prevention
- Always use parameterized queries or ORMs (like SQLModel, SQLAlchemy).
- Never construct SQL queries via string formatting or interpolation.
- Example: Use `session.exec(select(User).where(User.username == username))` instead of raw SQL concatenation.

## Hardcoded Credentials Detection
- Never commit AWS access keys, GitHub tokens, database passwords, or JWT secrets to source code.
- Store sensitive values in environment variables and access them using config loaders.

## Open Redirect Mitigation
- Validate target URLs before redirecting users. Use domain allowlists for dynamic destinations.