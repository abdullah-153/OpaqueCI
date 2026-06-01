# Database Query Optimization and Performance

## Unindexed Queries Prevention
- Ensure columns frequently filtered in `where` clauses (e.g. `user_id`, `email`, `status`) have database indexes.
- Avoid large table scans on production databases.

## Connection Pooling and Clean Closure
- Close database connections immediately after execution to prevent socket leaks.
- Utilize ORM connection pools (e.g., set pool_size, max_overflow).

## Prevent Memory Leaks
- Avoid loading full tables into memory; use paginated offsets and limits.