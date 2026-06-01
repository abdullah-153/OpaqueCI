# System Architecture and Layer Isolation

## Domain Logic Separation
- Never write business or database logic inside the controller or API router layer.
- Keep the server layer clean and delegate core logic to orchestrators or services.

## Circular Dependency Prevention
- Avoid imports that form loops (e.g. module A imports B, B imports A).
- Use local imports within functions or restructure modules if dependency cycles occur.

## Thread Lock Concurrency Safety
- Always release locks using contextual managers (`with lock:`) to prevent thread deadlocks.