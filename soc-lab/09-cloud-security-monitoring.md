# Practical 9: Cloud Security Monitoring

**Author:** Siddharth Raj | **Reg. No.:** 12410956
**Previous:** [Practical 8](08-incident-response-and-threat-hunting.md) | **Next:** [Practical 10: SOC Dashboard and Compliance Reporting](10-soc-dashboard-and-compliance.md)

## Expected outcomes

- CloudTrail management events collected in Wazuh, or analysed from a sanctioned sample.
- Ability to identify the actor, API action, source IP, region, resource and result from a cloud event.
- A cloud-specific detection and observation report.

## Approach

Two options were available. **Option A** sends live AWS CloudTrail logs to Wazuh. **Option B** is an offline fallback using sanitised CloudTrail JSON. I completed **Option B**, so no cloud account, cost or credentials were involved.

### Option A (reference design): AWS CloudTrail to Wazuh

1. Confirm CloudTrail Event history is available for the account.
2. Create a trail for **management events** with a clearly named lab S3 bucket (multi-Region trails are the console default).
3. Keep **data-event logging disabled**, since data events add cost and noise.
4. Create a **least-privilege IAM identity/role** for Wazuh to read the CloudTrail bucket. Never use the AWS root account for the integration.
5. Configure credentials on the Wazuh server using the method approved by the Wazuh documentation (for example a dedicated least-privilege identity).
6. Configure the Wazuh `aws-s3` module, validate, then restart the manager.
7. Generate a few harmless management actions and search for them under **Cloud security → Amazon Web Services**.

Conceptual `aws-s3` skeleton (bucket, region and credential options vary by environment and Wazuh version):

```xml
<wodle name="aws-s3">
  <disabled>no</disabled>
  <interval>10m</interval>
  <run_on_start>yes</run_on_start>
  <bucket type="cloudtrail">
    <name>YOUR-CLOUDTRAIL-BUCKET</name>
  </bucket>
</wodle>
```

## Option B: Offline analysis of sanitised CloudTrail JSON

I prepared a sanitised CloudTrail example based on AWS documentation samples and inspected it locally with `jq`.

![Sanitised CloudTrail sample in cloudtrail.json](images/p09-cloudtrail-sample-json.png)

Fields identified: `eventTime`, `eventSource`, `eventName`, `awsRegion`, `sourceIPAddress`, `userIdentity`, `requestParameters`, `responseElements` and `errorCode` / `errorMessage` (when present).

```bash
jq '.Records[] | {
  eventTime, eventSource, eventName, awsRegion, sourceIPAddress,
  userIdentity, requestParameters, responseElements, errorCode, errorMessage
}' cloudtrail.json
```

![Extracting key CloudTrail fields with jq](images/p09-jq-extract-fields.png)

```bash
jq '.Records[] | {
  eventTime,
  actor: .userIdentity.userName,
  identityType: .userIdentity.type,
  newUser: .responseElements.user.userName,
  mfa: .userIdentity.sessionContext
}' cloudtrail.json
```

![Actor and identity details](images/p09-jq-actor-identity.png)

![Individual field queries and response elements](images/p09-jq-event-details.png)

### Event interpretation

| Field | Observation |
|---|---|
| `userIdentity` | Mary (IAM user) |
| `eventName` | `CreateUser` |
| `eventSource` | `iam.amazonaws.com` |
| `sourceIPAddress` | 192.0.2.0 (documentation range) |
| `awsRegion` | us-east-1 |
| `requestParameters` | `userName: Richard` |
| `errorCode` | null / not present, so the call succeeded |

### Detection hypothesis

An IAM user creating another IAM user, especially from an unexpected source IP, is a possible persistence or privilege-escalation pattern. Supporting fields are `userIdentity` (who), `eventName` (what), `sourceIPAddress` (where from), `awsRegion`, `requestParameters` (which new user) and the absence of `errorCode` (success). In production this would be a detection rule on IAM user, key and policy changes by unusual identities or source addresses.

## Takeaway

Cloud audit events answer: *who did what, from where, in which region, and did it work?* Least-privilege access for the log reader and keeping data events off by default keep cloud monitoring both safe and affordable.
