<?php
// Configuration for the old billing portal, still in production.

$dbHost = 'db.internal.acme';
$apiKey = 'k4Jd8Qm2Xp9Rt6Vw3Zb7Nc5Hf1Ls0Ye';
$reportPath = '/var/reports';

return [
    'host' => $dbHost,
    'key' => $apiKey,
    'reports' => $reportPath,
];
