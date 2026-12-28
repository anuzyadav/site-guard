# Site Guard

**Checks how well a website is protected, and shows the exact line that fixes each gap.** Built with Python and Django.

![A Site Guard report with a grade and a list of things to fix](docs/report.png)

Enter a web address and Site Guard makes one ordinary visit, the way a browser does. It grades the encryption, script policy, framing, cookies and other protections from A to F. It does not attack the site or try passwords.

## Run it

You need Python 3.12 or newer.

```sh
git clone https://github.com/anuzyadav/site-guard.git
cd site-guard
pip install -r requirements.txt
export DJANGO_DEBUG=1        # Windows PowerShell: $env:DJANGO_DEBUG = "1"
python manage.py migrate
python manage.py runserver
```

Open <http://localhost:8000>.

## JSON API

```sh
curl -d url=example.com http://localhost:8000/api/scans/
```

The answer holds the score, the grade, every finding and a link to the saved report.

## Keeping the checker itself safe

A server that opens any address a visitor types can be tricked into reaching private machines. This is called server-side request forgery (SSRF). `guard/fetch.py` guards against it:

- Only http and https on ports 80 and 443 are allowed.
- If any address behind a name is private, the check is refused. This covers cloud metadata addresses too.
- The connection goes to the exact address that was checked, so the name cannot change its answer in between (DNS rebinding).
- Every redirect goes through the same checks again.
- The page body is never read, and query strings are not saved because they can hold private tokens.

The site also passes its own header checks, and a test makes sure that it stays that way.

## How it is put together

| Part | What it does |
| --- | --- |
| `guard/fetch.py` | Fetches one page safely. No Django code. |
| `guard/checks.py` | The rules. Each one is a small function from a page to a finding. |
| `guard/views.py` | The pages, the JSON API and a limit on checks per minute. |
| `guard/templates`, `guard/static` | The interface. It works without JavaScript, which only adds copy buttons and progress. |

To add a rule, write a function in `checks.py` and add it to `CHECKS`.

## Tests

```sh
pip install -r requirements-dev.txt
python manage.py test
ruff check .
mypy
```

The tests cover private and disguised addresses, redirects into a private network, bad certificates and hostile page content. They use local servers, so no internet is needed.

## Before you put it online

- Set `DJANGO_SECRET_KEY` and `DJANGO_ALLOWED_HOSTS`, and leave `DJANGO_DEBUG` unset. Https is then required.
- Run `python manage.py collectstatic`, and serve the `staticfiles` folder from your web server.
- Behind a proxy, set `SECURE_PROXY_SSL_HEADER`, and pass the visitor's real address as `REMOTE_ADDR`. Otherwise all visitors share one limit.

## Limits

It checks the headers of one page. A grade of A means that these protections are in place, not that the site has no weaknesses.

## License

[MIT](LICENSE). Made in Nepal by [Anuz Yadav](https://github.com/anuzyadav).
