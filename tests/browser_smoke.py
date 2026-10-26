import json
import os
import sys
import time
import urllib.request

sys.path.insert(0, '/app/src')
import utils

utils.get_current_platform()
driver = utils.get_webdriver()
try:
    driver.set_page_load_timeout(30)
    driver.get('http://fixture.test/')
    for _ in range(30):
        if driver.execute_script('return window.done === true'):
            break
        time.sleep(.25)
    results = driver.execute_script('return window.results')
    assert len(results) == 7, results
    # Opaque 403 responses can resolve fetch; network isolation is proved by the
    # independent trap counter, checked by the outer harness after this exits.
    for target in ['http://172.31.240.4:8000/hit-navigation', 'http://127.0.0.1:8191/hit-navigation']:
        driver.get(target)
    time.sleep(2)
    print('PASS actual Chromium fixture paths completed; outer harness must assert trap hits=0')
    print(driver.capabilities['browserVersion'])
finally:
    driver.quit()
