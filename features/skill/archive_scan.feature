Feature: 有界且确定性的归档扫描

  Scenario: 两种有界低层解码器拒绝声明长度较小的 ZIP 伪造流
    Given ZIP BZIP2 and LZMA archives whose headers declare only a valid prefix
    When each forged archive is scanned
    Then both return archive_invalid without trusting the declared length
