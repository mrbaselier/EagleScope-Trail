# Upgrade manual

Follow these steps in order. The backup comes first, so you can always go back.

1. **Make a full backup or snapshot of the machine.** Take a snapshot of the virtual machine, or a
   complete disk image, before anything else. This is the safest way back if the upgrade goes wrong.
2. **Export the data.** Sign in as an admin, open **Settings → Data**, and choose **Export**. Enter your
   password and keep the file somewhere safe.
3. **Check the version.** Open **Changelog** in the Docs section. A new major version (1.x to 2.0)
   asks you to accept the disclaimer again; minor and patch versions do not.
4. **Stop EagleScope.** In the folder with `docker-compose.yml`, run `docker compose down`.
5. **Get the new version.** Replace the EagleScope folder with the new release, or run
   `git pull` in it if you installed from git. Keep your `.env` file.
6. **Start it.** Run `docker compose up -d --build eaglescope`. Wait until
   `curl -s -o /dev/null -w "%{http_code}" http://localhost:8099/healthz` prints `200`.
7. **Sign in and check.** Accept the disclaimer when it appears. Open **Overview** and check that
   your projects and scans are there.
8. **If something is wrong,** go back to the old version. Then restore either the snapshot from step 1,
   or the export from step 2 with **Settings → Data → Import** (it needs the export file and your
   password, and it replaces the data). EagleScope also keeps a copy of the data as it was just before
   each import, in `exports/`.

Database changes are applied automatically at start. They run once, in order, and are recorded.

## Moving to another machine

A licence is for one installation. To move EagleScope to a new machine, first export your data and
keep the licence key. Then start the new installation, install the licence key there, and check that it
is accepted. If the old machine still holds the licence, the new one is refused until the licence is
released from the old machine, or until the old one has not contacted the licence service for 14 days
(then the licence can be activated elsewhere). Your licence provider can also release it manually.
