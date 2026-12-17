ALTER TABLE access_contestations
  ADD CONSTRAINT contestation_overturn_has_group
    CHECK (status <> 'overturned' OR restore_group_id IS NOT NULL) NOT VALID;
