# Lab attacker: curl, ffuf, hydra. Attacks run from here (172.30.0.66),
# never from the host (host traffic arrives from the Docker gateway IP).
FROM alpine:3.24.4
RUN apk add --no-cache curl ffuf hydra bash
CMD ["sleep", "infinity"]
