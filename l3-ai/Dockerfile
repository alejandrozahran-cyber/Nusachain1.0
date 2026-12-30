FROM python:3.11.18-slim-trixie@sha256:460ebf263e489b10d56154d7e3f4380623a3dbbb28c1c71d49a0a9766864801d

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV PYTHONPATH=/app/src

# The portable profile retains the existing development setup. The explicit
# audited Linux amd64 profile fails closed on unsupported platforms or hashes.
ARG L3_DEPENDENCY_PROFILE=portable
COPY requirements.txt requirements-linux-amd64-cp311.lock verify_dependency_lock.py ./
RUN case "$L3_DEPENDENCY_PROFILE" in \
      portable) pip install --no-cache-dir -r requirements.txt ;; \
      linux-amd64-cp311) python verify_dependency_lock.py --check-runtime \
        && pip install --no-cache-dir --force-reinstall --only-binary=:all: --require-hashes -r requirements-linux-amd64-cp311.lock ;; \
      *) echo "Unsupported L3 dependency profile" >&2; exit 1 ;; \
    esac

COPY . .

RUN useradd --system --no-create-home nusa && chown -R nusa:nusa /app
USER nusa

EXPOSE 8000

CMD ["python", "src/auditor.py"]
