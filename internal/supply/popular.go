package supply

import "strings"

var popularNPM = strings.Fields(`lodash react react-dom express axios chalk commander debug moment request async underscore vue webpack
typescript jquery next eslint prettier dotenv uuid rxjs socket.io mongoose tslib fs-extra glob yargs minimist semver rimraf mkdirp
bluebird classnames prop-types body-parser cors cookie-parser morgan helmet passport jsonwebtoken bcrypt bcryptjs nodemon pm2 jest
mocha chai sinon vitest vite rollup esbuild babel-core core-js inquirer ora execa cross-env cross-spawn concurrently husky lint-staged
node-fetch got superagent form-data multer sharp puppeteer playwright cheerio jsdom marked highlight.js date-fns dayjs immer redux
react-redux zustand styled-components tailwindcss postcss autoprefixer sass less svelte solid-js preact angular ember-source nuxt gatsby
fastify koa hapi nest prisma sequelize typeorm knex mysql mysql2 pg sqlite3 better-sqlite3 redis ioredis mongodb aws-sdk firebase stripe
twilio nodemailer winston pino bunyan log4js zod yup joi ajv validator qs query-string path-to-regexp mime mime-types chokidar ws
socket.io-client graphql apollo-server electron three chart.js echarts leaflet lodash-es ramda immutable nanoid shortid crypto-js
node-forge xml2js yaml js-yaml papaparse csv-parse archiver adm-zip tar unzipper node-gyp nan bindings debounce ms qrcode openai
anthropic langchain framer-motion react-router react-router-dom react-query swr formik react-hook-form lucide-react recharts clsx
discord.js telegraf mongoose-paginate dotenv-expand http-proxy http-proxy-middleware compression serve-static finalhandler send
whatwg-url iconv-lite safe-buffer readable-stream string-width strip-ansi ansi-styles supports-color color-convert`)

var popularPyPI = strings.Fields(`requests urllib3 boto3 botocore setuptools pip certifi charset-normalizer idna numpy pandas six
python-dateutil pyyaml s3transfer packaging typing-extensions cryptography fsspec click attrs jinja2 markupsafe pydantic flask django
fastapi uvicorn gunicorn starlette sqlalchemy pytest tox black flake8 mypy pylint isort scipy matplotlib scikit-learn tensorflow torch
keras pillow beautifulsoup4 lxml selenium scrapy celery redis psycopg2 psycopg2-binary pymongo pymysql aiohttp httpx websockets paramiko
fabric ansible openai anthropic langchain transformers tqdm rich typer colorama python-dotenv pyjwt bcrypt passlib marshmallow alembic
werkzeug itsdangerous pytz tzdata protobuf grpcio google-auth azure-core opencv-python nltk spacy gensim seaborn plotly dash streamlit
jupyter notebook ipython virtualenv poetry wheel twine sphinx docutils pygments coverage hypothesis faker arrow pendulum tenacity
loguru structlog sentry-sdk stripe twilio sendgrid discord-py python-telegram-bot djangorestframework django-cors-headers
python-multipart orjson ujson msgpack kafka-python pika elasticsearch opensearch-py pyspark airflow dbt-core psutil watchdog`)

var popularCrates = strings.Fields(`serde serde_json tokio rand syn quote libc log clap anyhow thiserror regex reqwest hyper chrono
itertools lazy_static once_cell futures bytes base64 sha2 uuid tracing env_logger rayon axum actix-web diesel sqlx openssl rustls`)

// legitNearNames are real packages that sit one edit away from a popular one.
var legitNearNames = map[string]bool{
	"preact": true, "lodash.merge": true, "colors": true, "color": true, "vite": true, "nuxt": true, "next": true,
	"mocha": true, "mochi": true, "ky": true, "ora": true, "joi": true, "yup": true, "chai": true, "qs": true, "pg": true,
	"ms": true, "ws": true, "koa": true, "got": true, "tar": true, "nan": true, "pino": true, "send": true, "less": true,
	"sass": true, "swr": true, "dash": true, "rich": true, "arrow": true, "dayjs": true, "knex": true, "hapi": true,
	"nest": true, "three": true, "enquirer": true, "reactn": true, "vue3": true, "mysql2": true, "redux": true,
	"request2": false, "nanoid": true, "uuidv4": true, "pytz": true, "tox": true, "isort": true, "httpx": true, "uvloop": true,
}
