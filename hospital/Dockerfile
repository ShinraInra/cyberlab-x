# Hospital training target. Reuses the backend image (already has fastapi + uvicorn),
# so it needs no package downloads — only the training app source is added.
FROM cyberlabx-backend:latest
COPY . /app/hospital
ENV HOSPITAL_DIR=/srv/hospital PORT=8070
USER 10001
EXPOSE 8070
CMD ["uvicorn", "hospital.app:app", "--host", "0.0.0.0", "--port", "8070"]
