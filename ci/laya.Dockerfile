# Application image plus the optional Laya worker, CPU only: the PyPI build of torch
# would add several GB of CUDA libraries. Build the root Dockerfile first.
ARG BASE=devsecops-agent:0.3.0
FROM ${BASE}
USER root
COPY requirements-laya.lock /tmp/
# The torch version is the one pinned in uv.lock; hashes are for x86_64 and aarch64.
RUN echo "torch==2.6.0+cpu --hash=sha256:59e78aa0c690f70734e42670036d6b541930b8eabbaa18d94e090abf14cc4d91 --hash=sha256:318290e8924353c61b125cdc8768d15208704e279e7757c113b9620740deca98" > /tmp/torch.txt \
    && pip install --no-cache-dir --no-deps --require-hashes --index-url https://download.pytorch.org/whl/cpu -r /tmp/torch.txt \
    && pip install --no-cache-dir --no-deps --require-hashes -r /tmp/requirements-laya.lock \
    && rm /tmp/torch.txt /tmp/requirements-laya.lock
USER agent
# The model (about 850 MB) is downloaded on first use and kept in the data volume.
ENV HF_HOME=/data/huggingface
