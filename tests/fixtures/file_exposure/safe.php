<?php
if ($_GET['name'] !== 'guide') {
    throw new Exception('not allowed');
}
readfile('/safe/guide.txt');
