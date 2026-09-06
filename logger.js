const winston = require('winston');

// Create a logger instance that formats logs as JSON
const logger = winston.createLogger({
    level: 'info', // Default log level
    defaultMeta: { program_name: 'sentinelforge' },
    format: winston.format.combine(
        winston.format.timestamp(),
        winston.format.json() // This is critical for Wazuh to easily parse the logs
    ),
    transports: [
        // Write all logs to a local file
        new winston.transports.File({ filename: 'security.log' }),
        // Also print to console for our own debugging during development
        new winston.transports.Console({
            format: winston.format.simple(),
        })
    ],
});

module.exports = logger;
