Feature: OS components smoke behaviour
  As a systems learner
  I want each component to build clean and run its demo
  So that I can study it without fighting the toolchain

  Scenario: Disk scheduler demo runs all algorithms
    Given the disk scheduler is built
    When I run it
    Then it prints a scheduler banner and completes

  Scenario: KV store demo writes and reads back
    Given the KV storage engine is built
    When I run it in a scratch directory
    Then it reports a PUT and creates its data directory

  Scenario: WASM runtime executes the built-in module
    Given the WASM runtime is built
    When I run it without a file argument
    Then the built-in hello module executes successfully
