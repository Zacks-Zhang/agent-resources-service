Feature: Immutable Skill root artifacts and deterministic content digests
  Root metadata, source identity, and immutable versions freeze caller input and
  bind format, manifest, entrypoint, role, and file metadata into one digest.

  Scenario: An immutable version recomputes the same digest for any file order
    Given a valid caller-scoped Skill and version fixture
    When the version digest is recomputed with reversed files and compared by key
    Then the digest matches and caller keys isolate the skill

  Scenario: Mutable metadata containers are copied into immutable tuples
    Given caller-owned list containers for tags and source allowlists
    When the metadata models are constructed and the caller mutates those lists
    Then the stored tuples do not change

  Scenario: Tampered digest material fails closed without disclosing content
    Given an immutable version whose expected digest is replaced
    When verification and version construction are attempted
    Then ContentDigestMismatch is raised without revealing manifest content
