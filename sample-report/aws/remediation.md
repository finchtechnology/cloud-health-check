# AWS remediation: sample output

Log lines from the remediation function (`/aws/lambda/healthcheck-remediate`) in the same sandbox session as the reports, after the stack was deployed through the pipeline. The account ID is redacted. Each change below was made with the AWS CLI by the sandbox user, like a change made by hand in the console.

## Notify mode (the default)

A security group rule opening SSH to the internet, and a new bucket with Block Public Access turned off. The function logs each finding (and publishes it to the alert topic) and changes nothing:

```json
{"actor": "arn:aws:iam::000000000000:user/<sandbox user>", "detail": "demo-open allowed SSH (22) from 0.0.0.0/0.", "event": "AuthorizeSecurityGroupIngress", "fix": "open-admin", "fixed": false, "mode": "notify", "region": "us-east-1", "resource": "sg-0608a384573b8eb80"}
{"actor": "arn:aws:iam::000000000000:user/<sandbox user>", "detail": "Block Public Access was off (BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets).", "event": "DeleteBucketPublicAccessBlock", "fix": "public-access", "fixed": false, "mode": "notify", "region": "us-east-1", "resource": "arn:aws:s3:::demo-public-6a4bf5c0"}
{"actor": "arn:aws:iam::000000000000:user/<sandbox user>", "detail": "New bucket has no tags besides Name.", "event": "CreateBucket", "fix": "needs-owner", "fixed": false, "mode": "notify", "region": "us-east-1", "resource": "arn:aws:s3:::demo-public-6a4bf5c0"}
```

## Enforce mode

The same changes again, after applying the stack with `mode = "enforce"` (which only changes the function's `MODE` setting and adds the write statements to its role). Each fix landed within seconds of the change:

```json
{"actor": "arn:aws:iam::000000000000:user/<sandbox user>", "detail": "demo-open allowed SSH (22) from 0.0.0.0/0; rules revoked.", "event": "AuthorizeSecurityGroupIngress", "fix": "open-admin", "fixed": true, "mode": "enforce", "region": "us-east-1", "resource": "sg-0608a384573b8eb80"}
{"actor": "arn:aws:iam::000000000000:user/<sandbox user>", "detail": "Block Public Access was off (BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets); turned all four back on.", "event": "CreateBucket", "fix": "public-access", "fixed": true, "mode": "enforce", "region": "us-east-1", "resource": "arn:aws:s3:::demo-public-9d9bd8fd"}
{"actor": "arn:aws:iam::000000000000:user/<sandbox user>", "detail": "New bucket has no tags besides Name; tagged needs-owner=true.", "event": "CreateBucket", "fix": "needs-owner", "fixed": true, "mode": "enforce", "region": "us-east-1", "resource": "arn:aws:s3:::demo-public-9d9bd8fd"}
```

Checked afterwards: the security group had no inbound rules left, and the bucket had all four Block Public Access settings on and the tag `needs-owner = true`.

One thing we saw: changes made in the first minute or two after the trail was created never reached EventBridge. Changes from then on arrived within seconds. Wait a few minutes after deploying before testing.
