# Lab

A scoped, local test environment. Everything SecFlow touches lives here, on
`localhost`, on a version I chose on purpose.

Nothing in this folder is pointed at a system I do not own.

## Kanboard

`docker-compose.yml` runs Kanboard 1.2.49, the version used in the
kanboard-security-assessment. It is known to carry the access-control issue
(CVE-2026-58660), which is why it is pinned.

```
cd lab
docker compose up -d
```

Open http://localhost:8080 and sign in as `admin` / `admin`, then change the
admin password.

## Set up the access-control case

1. Create a second project (Project B) and leave a task in it (task 3 in the
   assessment). The default admin owns it.
2. Create a low-privilege user (alice) and add her only to Project A.
3. Sign in as alice. The access-control tool runs as her.

## KB_SID

The access-control tool acts as the low-privilege user through her session
cookie.

1. Sign in as alice in the browser.
2. Open the browser dev tools, Application, Cookies, and copy the value of
   `KB_SID`.
3. Put it in a `.env` file at the repository root:

```
KB_SID=the-value-you-copied
ANTHROPIC_API_KEY=your-key
```

Never commit `.env`. It is in `.gitignore`.

## Header-scan target

`scan_headers` runs against the same instance, for example
`http://localhost:8080/`, which redirects to the login page.

## Reset

```
cd lab
docker compose down -v
docker compose up -d
```

`down -v` removes the volumes, so the lab goes back to a clean state.
