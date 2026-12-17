-- An overturn gives a group back only when the contested cut came from
-- that group's removal; the overturn of any other cut (a tool
-- disapproval, a termination, a rule change) is recorded with no group.

ALTER TABLE access_contestations
  DROP CONSTRAINT IF EXISTS contestation_overturn_has_group;
