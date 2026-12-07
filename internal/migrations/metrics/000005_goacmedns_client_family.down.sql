CREATE TABLE client_activity_daily_old (
    date TEXT NOT NULL,
    client_family TEXT NOT NULL CHECK (client_family IN ('lancert-cli','acme.sh','cert-manager','caddy','lego','traefik','certbot','curl','other','unknown')),
    accepted_updates INTEGER NOT NULL,
    PRIMARY KEY (date, client_family)
);

INSERT INTO client_activity_daily_old(date, client_family, accepted_updates)
SELECT date, CASE WHEN client_family = 'goacmedns' THEN 'other' ELSE client_family END,
       sum(accepted_updates)
FROM client_activity_daily
GROUP BY date, CASE WHEN client_family = 'goacmedns' THEN 'other' ELSE client_family END;

DROP TABLE client_activity_daily;
ALTER TABLE client_activity_daily_old RENAME TO client_activity_daily;

CREATE TABLE client_user_agent_daily_old (
    date TEXT NOT NULL,
    client_family TEXT NOT NULL CHECK (client_family IN ('lancert-cli','acme.sh','cert-manager','caddy','lego','traefik','certbot','curl','other','unknown')),
    user_agent TEXT NOT NULL CHECK (length(CAST(user_agent AS BLOB)) <= 512),
    accepted_updates INTEGER NOT NULL CHECK (accepted_updates >= 0),
    PRIMARY KEY (date, client_family, user_agent)
);

INSERT INTO client_user_agent_daily_old(date, client_family, user_agent, accepted_updates)
SELECT date, CASE WHEN client_family = 'goacmedns' THEN 'other' ELSE client_family END,
       user_agent, sum(accepted_updates)
FROM client_user_agent_daily
GROUP BY date, CASE WHEN client_family = 'goacmedns' THEN 'other' ELSE client_family END,
         user_agent;

DROP TABLE client_user_agent_daily;
ALTER TABLE client_user_agent_daily_old RENAME TO client_user_agent_daily;
