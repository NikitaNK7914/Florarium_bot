#pragma once

// Скопируй этот файл в secrets.h рядом с .ino и заполни реальными данными.
// Файл secrets.h добавлен в .gitignore и не попадёт на GitHub.

#define WIFI_SSID             "YOUR_WIFI_2_4G"
#define WIFI_PASS             "YOUR_WIFI_PASSWORD"

#define VPS_HOST              "1.2.3.4"
#define VPS_PORT              8080
#define DEVICE_TOKEN          "CHANGE_ME_RANDOM_HEX_TOKEN"

#define OTA_HOSTNAME          "florarium"

// 1 = тестовые цветные полосы для проверки передачи/склейки; 0 = пустая заглушка
#define CAM_STUB_TEST_PATTERN 1
