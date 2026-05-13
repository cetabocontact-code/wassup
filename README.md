# VIN Key Fob Agent

Simple live agent for finding OEM key fob / smart key / keyless transmitter part
numbers from a VIN.

## What it does

- Validates and decodes the VIN with the live NHTSA vPIC API.
- Searches live OEM and locksmith source pages using the decoded vehicle, not a
  stored VIN list.
- Extracts and ranks OEM-looking key fob part numbers from search snippets and
  fetched pages.
- Uses decoded-vehicle OEM fitment fallback rules for late-model vehicles where
  search engines surface blade keys, receivers, or superseded remotes first.
- Supports the main OEM groups plus BMW, Mercedes-Benz, Land Rover/Range Rover,
  Mazda, and Jaguar-style JLR part patterns.
- Includes an optional Excel test harness. VINs from the test file are read in
  memory only and are redacted from test output unless `--show-vin` is supplied.

## Run a lookup

```powershell
& 'C:\Users\rawes\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe' .\vin_key_fob_agent.py '<VIN>'
```

## Open the browser UI

```powershell
& 'C:\Users\rawes\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe' .\web_app.py
```

Then open `http://127.0.0.1:8787`.

JSON output:

```powershell
& 'C:\Users\rawes\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe' .\vin_key_fob_agent.py '<VIN>' --json
```

## Run the attached Excel tests

```powershell
& 'C:\Users\rawes\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe' .\vin_key_fob_agent.py --test-file 'C:\Users\rawes\Downloads\VIN Numbers.xlsx'
```

Useful test options:

- `--limit 5` runs only the first 5 cases.
- `--start 10` starts at case index 10.
- `--max-direct-fetches 12` checks more VIN-decoded OEM catalog URLs.
- `--show-vin` prints VINs in test output. By default, test VINs are redacted.
- `--verbose` prints each live search and fetched page.

The live test can take a while because each case hits NHTSA and remote catalog
pages. Running in chunks with `--start` and `--limit` avoids shell timeouts.

## Run the attached CSV batch tests

```powershell
& 'C:\Users\rawes\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe' .\vin_key_fob_agent.py --test-csv 'C:\Users\rawes\Downloads\vins batch 2  - Sheet2.csv'
```

The CSV harness treats replacement numbers as acceptable matches for the primary
recommended part, but the UI still shows one recommended OEM part number first.

## Deploy

The app is standard-library Python and includes a `Dockerfile` and `Procfile`.
Set `HOST`, `PORT`, and `DATA_DIR` in the deployment environment.

For Render, mount a persistent disk and set `DATA_DIR` to that path, for example
`/var/data/vin-agent`. If you skip the disk, access emails and error reports may
be lost on redeploy because Render's normal filesystem is ephemeral.

## Privacy notes

The lookup engine does not cache VINs or ship with the test VIN list. It sends
the VIN to NHTSA vPIC for decoding, then searches by decoded vehicle descriptors.

The browser UI saves access emails and report-error submissions privately on the
server under `DATA_DIR`:

- `access_emails.jsonl`
- `error_reports.jsonl`

Those files are not exposed by any public browser route.
