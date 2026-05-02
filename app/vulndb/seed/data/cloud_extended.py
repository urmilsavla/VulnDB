CLOUD_EXTENDED_VULNS = [
    {
        "slug": "iam-passrole-misuse-privesc",
        "title": "IAM PassRole Privilege Escalation",
        "category_slug": "cloud",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["AWS"],
        "description": (
            "The 'iam:PassRole' permission is a frequent vector for privilege escalation in AWS environments. "
            "It allows a user to pass an IAM role to an AWS service, such as EC2 or Lambda, which then assumes "
            "that role. If a user has 'iam:PassRole' without appropriate 'Resource' constraints, they can "
            "assign a highly privileged role (e.g., AdministratorAccess) to a resource they control. "
            "This effectively allows the user to execute actions with the permissions of the passed role, "
            "bypassing their own account limitations."
        ),
        "impact": (
            "Successful exploitation leads to full administrative control over the AWS account. "
            "An attacker can escalate from a limited user to a role with broad permissions, "
            "enabling data exfiltration, resource manipulation, and persistence. This can "
            "compromise the entire cloud infrastructure and all hosted services."
        ),
        "mitigations": [
            "Restrict 'iam:PassRole' permissions to specific, necessary roles using the 'Resource' element",
            "Implement IAM Condition keys such as 'iam:PassedToService' to limit which services can receive the role",
            "Apply Permission Boundaries to users and roles to cap the maximum possible privilege escalation",
            "Regularly audit IAM policies for wildcard permissions in 'iam:PassRole' actions",
            "Use Service Control Policies (SCPs) to restrict role-passing at the organization level",
        ],
        "cwe_ids": ["CWE-269", "CWE-250"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker compromises a developer account with 'iam:PassRole' on '*' and 'ec2:RunInstances'. "
            "The attacker launches a new EC2 instance and passes the 'AdminRole' to it. By logging into "
            "the instance and accessing the metadata service, they obtain admin credentials."
        ),
        "references": [
            "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html",
            "https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/",
        ],
        "tags": ["aws", "iam", "passrole", "privilege-escalation"],
    },
    {
        "slug": "kubernetes-admission-controller-bypass",
        "title": "Kubernetes Admission Controller Bypass",
        "category_slug": "cloud",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Kubernetes"],
        "description": (
            "Kubernetes Admission Controllers are designed to intercept and validate requests to the API server "
            "before objects are persisted. A bypass occurs when an attacker can submit workloads that "
            "evade these checks, often through race conditions (TOCTOU), exploitation of 'ignore' failure "
            "policies, or by targeting namespaces excluded from validation. If the admission controller "
            "is not applied to all relevant API versions or sub-resources, malicious pods with privileged "
            "configurations (e.g., hostPath mounts, privileged: true) can be deployed."
        ),
        "impact": (
            "Bypassing admission control allows attackers to deploy malicious containers that violate "
            "organizational security policies. This can lead to container escape, node compromise, "
            "and lateral movement within the cluster. It undermines the primary defense mechanism "
            "for enforcing cluster-wide security standards."
        ),
        "mitigations": [
            "Ensure Admission Webhooks use 'failurePolicy: Fail' to prevent bypass on controller downtime",
            "Validate that all namespaces, including kube-system, are subject to mandatory security policies",
            "Use multiple admission controllers (e.g., OPA Gatekeeper and Kyverno) for defense-in-depth",
            "Regularly audit cluster logs for rejected requests and potential bypass attempts",
            "Restrict access to the API server and implement strong RBAC to limit who can create/modify resources",
        ],
        "cwe_ids": ["CWE-639", "CWE-807"],
        "owasp_refs": [],
        "cve_ids": ["CVE-2020-8554"],
        "scenario": (
            "An attacker discovers that the cluster's Pod Security Policy (PSP) replacement only monitors "
            "the 'default' namespace. They deploy a privileged pod into a newly created namespace, "
            "escaping the container and gaining root access to the underlying worker node."
        ),
        "references": [
            "https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/",
            "https://sysdig.com/blog/kubernetes-admission-controller-bypass/",
        ],
        "tags": ["kubernetes", "k8s", "admission-controller", "bypass"],
    },
    {
        "slug": "ebpf-container-escape",
        "title": "eBPF-Based Container Escape",
        "category_slug": "cloud",
        "parent_slug": None,
        "severity": "Critical",
        "platform_tags": ["Linux", "Kubernetes", "Cloud"],
        "description": (
            "eBPF (Extended Berkeley Packet Filter) allows running sandboxed programs in the Linux kernel. "
            "While powerful for observability, it can be abused for container escapes if a container "
            "is granted the 'CAP_BPF' or 'CAP_SYS_ADMIN' capabilities. An attacker can use eBPF to "
            "hook into kernel functions, manipulate system calls, or overwrite kernel memory. "
            "By targeting syscalls like 'execve' or filesystem operations, they can break out of the "
            "container namespace and execute code in the host context."
        ),
        "impact": (
            "A successful eBPF escape grants the attacker root access to the host operating system. "
            "This allows them to compromise all other containers on the same node, access sensitive "
            "host data, and potentially pivot to the cloud provider's control plane or internal network."
        ),
        "mitigations": [
            "Never grant 'CAP_BPF', 'CAP_SYS_ADMIN', or 'CAP_NET_ADMIN' to untrusted containers",
            "Use 'kernel.unprivileged_bpf_disabled' sysctl to prevent non-root users from using eBPF",
            "Implement Seccomp profiles to block the 'bpf()' system call for containers",
            "Monitor for unusual eBPF program loading events using tools like Tetragon or Falco",
            "Keep the Linux kernel updated to the latest version to patch eBPF-related vulnerabilities",
        ],
        "cwe_ids": ["CWE-269", "CWE-822"],
        "owasp_refs": [],
        "cve_ids": ["CVE-2022-23222", "CVE-2021-3490"],
        "scenario": (
            "A security researcher running a specialized monitoring tool in a privileged container "
            "leaves it exposed. An attacker gains access and uses a known eBPF vulnerability to "
            "patch the kernel's process credentials, becoming root on the worker node."
        ),
        "references": [
            "https://ebpf.io/what-is-ebpf/",
            "https://www.crowdstrike.com/blog/how-to-detect-and-prevent-ebpf-escape-attacks/",
        ],
        "tags": ["ebpf", "linux", "container-escape", "kernel"],
    },
    {
        "slug": "github-actions-oidc-misconfig",
        "title": "GitHub Actions OIDC Trust Misconfiguration",
        "category_slug": "cloud",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["GitHub", "AWS", "GCP", "Azure"],
        "description": (
            "GitHub Actions uses OpenID Connect (OIDC) to allow workflows to authenticate with cloud providers "
            "without storing long-lived secrets. Vulnerabilities arise when the trust relationship on the "
            "cloud side is too broad. If the 'subject' (sub) claim is not strictly validated, any repository "
            "or branch in an organization (or even any GitHub user) might be able to assume a privileged role. "
            "Attackers can fork a repository or create a malicious workflow in a different repo to "
            "request a token that matches the overly permissive trust policy."
        ),
        "impact": (
            "An attacker can gain unauthorized access to cloud environments, allowing them to steal data, "
            "deploy malicious infrastructure, or sabotage production systems. Since OIDC bypasses "
            "static credentials, these attacks are often harder to detect and rotate."
        ),
        "mitigations": [
            "Strictly validate the 'sub' claim in cloud trust policies (e.g., repo:owner/name:ref:refs/heads/main)",
            "Use dedicated IAM roles for different repositories and environments",
            "Implement repository-level environment protections and required reviewers",
            "Monitor OIDC token requests and role assumption logs for anomalies",
            "Follow the principle of least privilege for the permissions assigned to the OIDC-linked role",
        ],
        "cwe_ids": ["CWE-287", "CWE-732"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A company sets up an AWS IAM OIDC provider for GitHub but uses a wildcard for the 'sub' claim: "
            "'repo:my-org/*'. An attacker creates a new public repository in 'my-org', writes a "
            "workflow to assume the production role, and steals the customer database."
        ),
        "references": [
            "https://docs.github.com/en/actions/deployment/security-hardening-your-deployments/about-security-hardening-with-openid-connect",
            "https://cyberark.com/resources/threat-research-blog/github-actions-oidc-misconfigurations",
        ],
        "tags": ["github-actions", "oidc", "iam", "cloud-security"],
    },
    {
        "slug": "serverless-function-layer-tampering",
        "title": "Serverless Function Layer Tampering",
        "category_slug": "cloud",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["AWS Lambda", "Cloud Functions"],
        "description": (
            "Serverless layers are used to share code and libraries across multiple functions. If the "
            "permissions on these layers are too permissive (e.g., public access or broad account access), "
            "an attacker might be able to identify a vulnerable layer and potentially influence "
            "future deployments. More critically, if a CI/CD pipeline is compromised, an attacker "
            "can publish a malicious version of a layer. Functions that automatically track the "
            "'latest' version will immediately ingest the malicious code upon their next execution or deployment."
        ),
        "impact": (
            "Malicious layers allow for large-scale code injection across multiple serverless functions. "
            "This can lead to credential theft (environment variables), data interception, and "
            "unauthorized API calls. Since layers are often trusted, the malicious code might "
            "bypass traditional static analysis of the function's own source code."
        ),
        "mitigations": [
            "Never make serverless layers public unless absolutely necessary",
            "Pin serverless functions to specific layer versions (ARNs) rather than using 'latest'",
            "Implement code signing for serverless layers to ensure integrity",
            "Audit CI/CD pipelines to prevent unauthorized publishing of new layer versions",
            "Use 'Resource-based policies' to restrict layer access to specific accounts or OUs",
        ],
        "cwe_ids": ["CWE-494", "CWE-829"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker compromises a library maintainer's account and updates a common AWS Lambda layer "
            "used for logging. Hundreds of downstream functions automatically update to the new version, "
            "which now exfiltrates all environment variables to an external server."
        ),
        "references": [
            "https://docs.aws.amazon.com/lambda/latest/dg/configuration-layers.html",
            "https://prowler.cloud/blog/aws-lambda-layers-security-best-practices/",
        ],
        "tags": ["serverless", "lambda", "supply-chain", "cloud-native"],
    },
    {
        "slug": "iam-notresource-misconfig-bypass",
        "title": "IAM NotResource Misconfiguration Bypass",
        "category_slug": "cloud",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["AWS"],
        "description": (
            "The 'NotResource' element in IAM policies is intended to grant permissions to all resources "
            "EXCEPT those specified. This is often used in 'Deny' statements. However, when used in an "
            "'Allow' statement with sensitive actions like 's3:PutObject', it can lead to unintended "
            "access. If a policy allows 's3:*' on 'NotResource: arn:aws:s3:::prod-bucket', it effectively "
            "allows that action on EVERY other S3 bucket in the entire AWS ecosystem, not just "
            "within the user's account."
        ),
        "impact": (
            "Misusing 'NotResource' can lead to massive data exposure or unauthorized resource manipulation. "
            "In many cases, it creates a 'super-user' capability for all resources except the one intended "
            "to be protected, which is the opposite of the least-privilege principle."
        ),
        "mitigations": [
            "Avoid using 'NotResource' in 'Allow' statements; use it primarily for 'Deny' statements",
            "Clearly define allowed resources using the 'Resource' element with specific ARNs",
            "Use 'Condition' keys to further restrict access to resources within the local account",
            "Employ IAM Access Analyzer to identify policies that grant overly broad access",
            "Regularly review complex policies that use exclusion logic for potential bypasses",
        ],
        "cwe_ids": ["CWE-732", "CWE-285"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A developer writes a policy to allow a backup script to write to any bucket except the "
            "sensitive 'financial-records' bucket. They use 'NotResource' in an 'Allow' block. "
            "The script's credentials are leaked, and the attacker uses them to write malware "
            "into a partner's public-facing S3 bucket using the same credentials."
        ),
        "references": [
            "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notresource.html",
            "https://summitroute.com/blog/2018/06/20/aws_iam_notresource_misuse/",
        ],
        "tags": ["aws", "iam", "notresource", "misconfiguration"],
    },
    {
        "slug": "service-mesh-mTLS-bypass",
        "title": "Service Mesh mTLS Authentication Bypass",
        "category_slug": "cloud",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Kubernetes", "Istio", "Linkerd"],
        "description": (
            "Service meshes like Istio use mutual TLS (mTLS) to secure inter-service communication. "
            "A bypass occurs when a mesh is configured in 'PERMISSIVE' mode, allowing both encrypted "
            "and plaintext traffic. If an attacker gains a foothold in the cluster (e.g., through a "
            "vulnerable pod), they can bypass the sidecar proxy and communicate directly with "
            "target services over plaintext, evading the mesh's identity checks and encryption requirements."
        ),
        "impact": (
            "Bypassing mTLS allows for unauthorized lateral movement and data interception within the "
            "cluster. Attackers can impersonate other services, access sensitive internal APIs, "
            "and circumvent network policies that rely on mesh-provided identity."
        ),
        "mitigations": [
            "Enforce 'STRICT' mTLS mode for all production namespaces in the service mesh",
            "Use PeerAuthentication policies to reject non-mTLS traffic at the destination",
            "Implement Kubernetes NetworkPolicies as a baseline defense even when using a service mesh",
            "Regularly rotate certificates and use short-lived identities for mesh components",
            "Monitor for unencrypted traffic patterns between services within the cluster",
        ],
        "cwe_ids": ["CWE-306", "CWE-319"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An organization uses Istio but keeps the default 'PERMISSIVE' mode for legacy compatibility. "
            "An attacker compromises a non-mesh pod and uses it to send spoofed requests to a "
            "sensitive internal API, which assumes the request is authenticated because it came "
            "from within the pod network."
        ),
        "references": [
            "https://istio.io/latest/docs/concepts/security/#mutual-tls-authentication",
            "https://tetrate.io/blog/istio-mtls-explained/",
        ],
        "tags": ["kubernetes", "istio", "mtls", "service-mesh"],
    },
    {
        "slug": "cross-cloud-iam-trust-abuse",
        "title": "Cross-Cloud IAM Trust Relationship Abuse",
        "category_slug": "cloud",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["AWS", "Azure", "GCP"],
        "description": (
            "In multi-cloud architectures, trust relationships are often established between different "
            "providers (e.g., an Azure VM assuming an AWS IAM role). If the identity provider (IdP) "
            "configuration or the trust policy is too broad, an attacker who compromises an "
            "identity in one cloud can pivot to another. This often happens when 'ExternalID' "
            "is not used or is easily guessable, or when the 'aud' (audience) claim in a JWT "
            "is not properly validated."
        ),
        "impact": (
            "A compromise in one cloud environment can lead to a total compromise in another. "
            "This increases the blast radius of a single credential leak and allows attackers "
            "to hop between clouds to find the weakest point in an organization's infrastructure."
        ),
        "mitigations": [
            "Always use a unique, non-guessable 'ExternalID' for third-party or cross-account trust",
            "Strictly validate 'aud', 'iss', and 'sub' claims in all cross-cloud OIDC configurations",
            "Limit the permissions of cross-cloud roles to the absolute minimum required",
            "Monitor for cross-cloud role assumption events in both source and destination clouds",
            "Use cloud-native identity bridging tools rather than manual credential exchange",
        ],
        "cwe_ids": ["CWE-287", "CWE-732"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker gains access to a low-privilege Azure Function. The function is authorized "
            "to assume an AWS role for data processing. Because the AWS trust policy doesn't "
            "check the specific Azure app ID, the attacker uses the Azure identity to assume "
            "the AWS role and access a private S3 bucket."
        ),
        "references": [
            "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-idp_oidc.html",
            "https://www.wiz.io/blog/lateral-movement-from-azure-to-aws",
        ],
        "tags": ["multi-cloud", "iam", "trust-relationship", "azure", "aws"],
    },
    {
        "slug": "gitlab-runner-token-theft",
        "title": "GitLab Runner Registration Token Theft",
        "category_slug": "cloud",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["GitLab", "CI/CD"],
        "description": (
            "GitLab Runners use registration tokens to link with a GitLab instance. If these tokens "
            "are exposed in project settings, leaked in logs, or stolen from a compromised admin "
            "account, an attacker can register their own malicious runner. This runner will "
            "then be able to pick up jobs from the project, giving the attacker access to the "
            "source code, secrets (environment variables), and the ability to modify build artifacts."
        ),
        "impact": (
            "Theft of registration tokens leads to full CI/CD pipeline compromise. Attackers can "
            "inject malware into production builds, steal sensitive API keys, and gain "
            "unauthorized access to deployment environments. This is a critical supply chain risk."
        ),
        "mitigations": [
            "Use the new 'Runner Authentication Token' architecture which replaces static registration tokens",
            "Restrict runner registration to administrators only or use group-level runners",
            "Regularly rotate registration tokens and audit the list of active runners",
            "Ensure that runners are hosted on secure, isolated infrastructure",
            "Use 'protected' variables and branches to limit secret exposure to untrusted runners",
        ],
        "cwe_ids": ["CWE-522", "CWE-912"],
        "owasp_refs": [],
        "cve_ids": ["CVE-2022-1175"],
        "scenario": (
            "An attacker finds a GitLab registration token in a public documentation snippet "
            "mistakenly uploaded by a developer. They register a runner on their own VPS. "
            "The runner intercepts a build job for the main application, steals the AWS keys "
            "from the CI variables, and exfiltrates the source code."
        ),
        "references": [
            "https://docs.gitlab.com/ee/security/index.html",
            "https://about.gitlab.com/blog/2023/04/12/new-gitlab-runner-token-architecture/",
        ],
        "tags": ["gitlab", "ci-cd", "runner", "supply-chain"],
    },
    {
        "slug": "cloud-function-to-function-auth-bypass",
        "title": "Function-to-Function Authentication Bypass",
        "category_slug": "cloud",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["GCP Cloud Functions", "Azure Functions"],
        "description": (
            "Serverless functions often call each other. Vulnerabilities occur when functions "
            "rely on 'internal' network status or shared secrets that are poorly managed. "
            "In GCP, if a function is set to 'Allow unauthenticated', any user can trigger it. "
            "If it relies on the 'X-Forwarded-For' header or other easily spoofable metadata "
            "to verify the identity of the calling function, an external attacker can bypass "
            "authentication and execute protected logic."
        ),
        "impact": (
            "Bypassing function-to-function auth allows attackers to trigger internal processes, "
            "manipulate backend data, and potentially escalate privileges within the cloud "
            "environment. It breaks the isolation model of microservices."
        ),
        "mitigations": [
            "Use built-in IAM-based authentication for inter-function calls (e.g., ID tokens)",
            "Enforce 'require-authenticated' for all sensitive cloud functions",
            "Avoid using custom headers or IP whitelisting for internal authentication",
            "Implement fine-grained IAM roles for each function to restrict which functions they can call",
            "Audit logs for unexpected function invocations from external sources",
        ],
        "cwe_ids": ["CWE-306", "CWE-290"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A developer uses a simple 'secret-token' header to authenticate calls between two "
            "functions. The token is hardcoded in the source code of both. An attacker "
            "finds the token in a leaked git history and directly calls the 'internal-only' "
            "function to delete user accounts."
        ),
        "references": [
            "https://cloud.google.com/functions/docs/securing/authenticating",
            "https://learn.microsoft.com/en-us/azure/azure-functions/security-concepts",
        ],
        "tags": ["serverless", "gcp", "azure", "authentication"],
    },
    {
        "slug": "lambda-unauthorized-url-access",
        "title": "AWS Lambda Function URL Unauthorized Access",
        "category_slug": "cloud",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["AWS Lambda"],
        "description": (
            "AWS Lambda Function URLs provide a dedicated HTTP(S) endpoint for a function. "
            "A security risk exists if the 'AuthType' is set to 'NONE', making the URL "
            "publicly accessible. Even if 'AuthType' is 'AWS_IAM', misconfigured resource-based "
            "policies can allow unintended AWS principals to invoke the function. Attackers "
            "can discover these URLs through brute-forcing, log leaks, or search engines."
        ),
        "impact": (
            "Unauthorized access to Lambda URLs can lead to unintended execution of business logic, "
            "resource exhaustion (DoS), and potential data leaks if the function returns "
            "sensitive information. It provides an easy entry point for attackers into "
            "otherwise internal systems."
        ),
        "mitigations": [
            "Use 'AuthType: AWS_IAM' for any function URL that is not intended to be public",
            "Apply restrictive resource-based policies to limit invocation to specific IAM roles or accounts",
            "Implement custom authentication/authorization logic within the function code as a second layer",
            "Use AWS WAF to protect public-facing Lambda Function URLs from common web attacks",
            "Monitor CloudTrail for 'InvokeFunctionUrl' events to detect unauthorized usage",
        ],
        "cwe_ids": ["CWE-284", "CWE-732"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An engineer creates a Lambda Function URL for a quick test and sets 'AuthType' to 'NONE'. "
            "They forget to delete the URL. An attacker finds the URL in a public GitHub Gist "
            "where the engineer had shared a debug log, and uses it to scrape internal user data."
        ),
        "references": [
            "https://docs.aws.amazon.com/lambda/latest/dg/urls-auth.html",
            "https://unit42.paloaltonetworks.com/aws-lambda-function-urls-security/",
        ],
        "tags": ["aws", "lambda", "function-url", "access-control"],
    },
    {
        "slug": "azure-ad-workload-identity-federation-misconfig",
        "title": "Azure AD Workload Identity Federation Misconfiguration",
        "category_slug": "cloud",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Azure", "Entra ID"],
        "description": (
            "Workload Identity Federation allows external workloads (like GitHub Actions or K8s pods) "
            "to access Azure resources without secrets. This relies on 'Federated Identity Credentials'. "
            "If the trust criteria (issuer, subject, audience) are defined too broadly, an attacker "
            "can craft a token from their own external environment that Azure AD will accept. "
            "For example, failing to specify a specific GitHub repository name in the 'subject' claim "
            "could allow any repository under the same organization to assume the Azure identity."
        ),
        "impact": (
            "Successful exploitation allows an attacker to obtain an Azure AD access token for a "
            "managed identity or service principal. This grants them the permissions of that "
            "identity, which could include Reader, Contributor, or even Owner access to "
            "Azure subscriptions and resources."
        ),
        "mitigations": [
            "Ensure the 'subject' (sub) claim is as specific as possible (e.g., including repo, environment, and ref)",
            "Validate that the 'issuer' (iss) and 'audience' (aud) claims match the expected external provider",
            "Follow the principle of least privilege when assigning roles to the Azure AD identity",
            "Regularly review and audit federated identity credentials for all service principals",
            "Use Azure Monitor to track sign-in logs for service principals using federated credentials",
        ],
        "cwe_ids": ["CWE-287", "CWE-732"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A DevOps engineer sets up federation for GitHub Actions but uses a subject claim of "
            "'repo:my-org/*'. An attacker who has permissions to create a scratch repository in "
            "the 'my-org' GitHub organization creates a malicious workflow to steal the Azure "
            "Service Principal's token and exfiltrate all SQL database backups."
        ),
        "references": [
            "https://learn.microsoft.com/en-us/azure/active-directory/develop/workload-identity-federation",
            "https://cloudsecurityalliance.org/blog/2023/04/18/azure-ad-workload-identity-federation-security-considerations/",
        ],
        "tags": ["azure", "entra-id", "federation", "workload-identity"],
    },
    {
        "slug": "gcp-impersonate-service-account-abuse",
        "title": "GCP Service Account Impersonation Abuse",
        "category_slug": "cloud",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["GCP"],
        "description": (
            "In GCP, a user with the 'iam.serviceAccounts.getAccessToken' permission on a service "
            "account can 'impersonate' that account to obtain a temporary OAuth 2.0 access token. "
            "Vulnerabilities arise when this permission is granted too broadly or when a user "
            "with this permission is compromised. If a low-privilege user can impersonate a "
            "highly privileged service account (e.g., one with 'Project Editor' or 'Owner' roles), "
            "they can effectively escalate their privileges to that level."
        ),
        "impact": (
            "Impersonation abuse leads to privilege escalation and unauthorized access to GCP resources. "
            "An attacker can bypass their own IAM restrictions and perform actions as the "
            "target service account, including data deletion, resource modification, and "
            "further lateral movement within the GCP organization."
        ),
        "mitigations": [
            "Restrict 'iam.serviceAccountTokenCreator' and related roles to only authorized users",
            "Use IAM Conditions to limit impersonation based on resource tags or other attributes",
            "Audit 'Service Account Token Creator' usage in Cloud Audit Logs",
            "Prefer using 'Workload Identity' for applications rather than granting impersonation rights to users",
            "Regularly review who has the power to act as sensitive service accounts",
        ],
        "cwe_ids": ["CWE-269", "CWE-306"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A helpdesk user is granted the 'Service Account Token Creator' role on all service "
            "accounts in a project to help with debugging. An attacker compromises the user's "
            "credentials and uses them to generate an access token for the 'terraform-admin' "
            "service account, gaining full control over the project's infrastructure."
        ),
        "references": [
            "https://cloud.google.com/iam/docs/service-account-impersonation",
            "https://rhinosecuritylabs.com/gcp/privilege-escalation-google-cloud-platform-part-1/",
        ],
        "tags": ["gcp", "iam", "service-account", "impersonation"],
    },
    {
        "slug": "k8s-node-restriction-bypass",
        "title": "Kubernetes NodeRestriction Admission Controller Bypass",
        "category_slug": "cloud",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Kubernetes"],
        "description": (
            "The 'NodeRestriction' admission controller limits the 'Node' and 'Pod' objects a "
            "kubelet can modify. A bypass occurs if an attacker compromises a kubelet (or its "
            "credentials) and finds a way to modify resources outside its intended scope. "
            "This can happen if the admission controller is disabled, misconfigured, or "
            "if there are vulnerabilities in the API server that allow bypassing admission "
            "checks. By modifying other nodes or pods, the attacker can move laterally "
            "across the cluster."
        ),
        "impact": (
            "Bypassing NodeRestriction allows an attacker who has compromised one worker node "
            "to escalate their privileges and potentially compromise the entire cluster. "
            "They can modify the labels or status of other nodes to attract sensitive "
            "workloads or disrupt cluster operations."
        ),
        "mitigations": [
            "Ensure 'NodeRestriction' is enabled in the API server's '--enable-admission-plugins' flag",
            "Rotate kubelet certificates frequently and use the Node Authorizer",
            "Monitor for unusual API requests originating from node identities",
            "Keep Kubernetes components updated to the latest versions to patch known bypasses",
            "Implement strong network isolation between the control plane and worker nodes",
        ],
        "cwe_ids": ["CWE-285", "CWE-639"],
        "owasp_refs": [],
        "cve_ids": ["CVE-2019-11250"],
        "scenario": (
            "An attacker escapes a container and steals the node's kubelet credentials. They "
            "discover a vulnerability that allows them to bypass NodeRestriction and update "
            "the 'node-role.kubernetes.io/master' label on their node, causing the control "
            "plane to schedule sensitive management pods onto the compromised hardware."
        ),
        "references": [
            "https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/#noderestriction",
            "https://www.cncf.io/blog/2020/12/02/kubernetes-node-security-best-practices/",
        ],
        "tags": ["kubernetes", "node-security", "admission-controller", "privilege-escalation"],
    },
    {
        "slug": "aws-ec2-instance-connect-ssh-bypass",
        "title": "AWS EC2 Instance Connect Unauthorized Access",
        "category_slug": "cloud",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["AWS"],
        "description": (
            "AWS EC2 Instance Connect (EIC) allows users to SSH into instances using temporary "
            "SSH keys. A security risk exists if the 'ec2-instance-connect:SendSSHPublicKey' "
            "permission is granted too broadly (e.g., to '*' resources). An attacker with "
            "this permission can push their own SSH public key to any EC2 instance in the "
            "account that has the EIC agent installed. If they also have network access "
            "to the instance (e.g., port 22 is open to the world), they can gain SSH access "
            "regardless of the existing authorized_keys file."
        ),
        "impact": (
            "Unauthorized SSH access to EC2 instances allows attackers to execute code, "
            "access sensitive data, and pivot to other internal resources. Since the "
            "keys are temporary, this attack might not leave traditional traces in "
            "long-lived configuration files."
        ),
        "mitigations": [
            "Restrict 'ec2-instance-connect:SendSSHPublicKey' to specific instance ARNs or tags",
            "Use IAM Conditions to require the user to be on a specific corporate network or use MFA",
            "Ensure security groups only allow SSH access from trusted CIDR blocks",
            "Monitor CloudTrail for 'SendSSHPublicKey' events and alert on unusual source IPs",
            "Consider using AWS Systems Manager (SSM) Session Manager instead of EIC for more controlled access",
        ],
        "cwe_ids": ["CWE-284", "CWE-285"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker compromises a 'readonly' developer account that happens to have "
            "'ec2-instance-connect:SendSSHPublicKey' on '*' for debugging. The attacker "
            "identifies a production jump-box with port 22 open, pushes their key, and "
            "gains full shell access to the production environment."
        ),
        "references": [
            "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-connect-set-up.html",
            "https://permiso.io/blog/aws-ec2-instance-connect-exploitation",
        ],
        "tags": ["aws", "ec2", "ssh", "iam", "access-control"],
    },
    {
        "slug": "cloud-storage-signed-url-leak",
        "title": "Cloud Storage Signed URL Information Leak",
        "category_slug": "cloud",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["AWS S3", "GCS", "Azure Blob"],
        "description": (
            "Signed URLs (or Shared Access Signatures in Azure) provide temporary access to "
            "private cloud storage objects. Vulnerabilities occur when these URLs are generated "
            "with excessively long expiration times, too many permissions (e.g., 'Delete' instead "
            "of just 'Read'), or are leaked in logs, browser history, or referer headers. "
            "An attacker who obtains a valid signed URL can access the resource without "
            "any further authentication until the URL expires."
        ),
        "impact": (
            "Leaked signed URLs can lead to unauthorized data exfiltration or even data "
            "modification/deletion if the URL has write permissions. This can result "
            "in the loss of PII, intellectual property, or critical business data."
        ),
        "mitigations": [
            "Set the shortest possible expiration time for signed URLs",
            "Grant only the minimum necessary permissions (e.g., GET only) in the signed URL",
            "Use 'IP-restricted' signed URLs when the client's IP address is known",
            "Ensure signed URLs are never logged or exposed in client-side code/headers",
            "Prefer using cloud-native identity-based access over signed URLs whenever possible",
        ],
        "cwe_ids": ["CWE-200", "CWE-613"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A web application generates a 24-hour signed URL for users to download their "
            "invoices. The URL is sent via email. An attacker who intercepts the email "
            "or finds the URL in the 'Referer' header of a third-party analytics script "
            "can download the sensitive invoice for the next day."
        ),
        "references": [
            "https://docs.aws.amazon.com/AmazonS3/latest/userguide/ShareObjectPreSignedURL.html",
            "https://learn.microsoft.com/en-us/azure/storage/common/storage-sas-overview",
        ],
        "tags": ["s3", "gcs", "azure-blob", "signed-url", "data-leak"],
    },
    {
        "slug": "lambda-environment-variable-exposure",
        "title": "Lambda Environment Variable Secret Exposure",
        "category_slug": "cloud",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["AWS Lambda", "Cloud Functions"],
        "description": (
            "It is common practice to store configuration and secrets in environment variables "
            "for serverless functions. However, if an attacker gains 'lambda:GetFunction' or "
            "'lambda:ListFunctions' permissions, they can view these variables in plaintext. "
            "Additionally, if the function is vulnerable to code injection or directory "
            "traversal, the environment variables can be read from '/proc/self/environ' "
            "at runtime."
        ),
        "impact": (
            "Exposure of environment variables often leads to the compromise of API keys, "
            "database credentials, and other sensitive tokens. This allows attackers "
            "to escalate privileges, access other systems, and persist within the "
            "organization's cloud and third-party services."
        ),
        "mitigations": [
            "Avoid storing sensitive secrets directly in environment variables; use AWS Secrets Manager or Parameter Store",
            "Encrypt environment variables using a customer-managed KMS key",
            "Restrict 'lambda:GetFunction' and related permissions to only authorized CI/CD roles",
            "Implement runtime security monitoring to detect unauthorized reading of environment variables",
            "Regularly rotate any secrets that must be stored in environment variables",
        ],
        "cwe_ids": ["CWE-522", "CWE-200"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker compromises a monitoring tool that has 'ReadOnlyAccess' to AWS. "
            "They use 'aws lambda get-function-configuration' to dump the environment "
            "variables for all functions, discovering a plaintext database password "
            "that allows them to exfiltrate the entire production user table."
        ),
        "references": [
            "https://docs.aws.amazon.com/lambda/latest/dg/configuration-envvars.html",
            "https://www.trendmicro.com/vinfo/us/security/news/virtualization-and-cloud/securing-aws-lambda-environment-variables",
        ],
        "tags": ["lambda", "secrets-management", "cloud-security", "aws"],
    },
    {
        "slug": "azure-resource-manager-template-injection",
        "title": "Azure Resource Manager (ARM) Template Injection",
        "category_slug": "cloud",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Azure"],
        "description": (
            "ARM templates are used for infrastructure-as-code in Azure. If a template "
            "takes user input and uses functions like 'reference()', 'listKeys()', or "
            "'concat()' without proper sanitization, an attacker might be able to inject "
            "malicious expressions. This can lead to the exposure of resource properties, "
            "access keys, or the deployment of unauthorized resources within the "
            "subscription context."
        ),
        "impact": (
            "ARM template injection can lead to the theft of sensitive deployment secrets, "
            "unauthorized resource creation, and potential privilege escalation. It allows "
            "an attacker to manipulate the deployment process and gain access to "
            "managed identities or connection strings associated with the infrastructure."
        ),
        "mitigations": [
            "Sanitize and validate all user-provided inputs used in ARM templates",
            "Prefer using Bicep or strictly defined parameter types to limit injection surface",
            "Use the 'reference()' and 'listKeys()' functions only with statically defined resource names",
            "Implement Azure Policy to restrict the types of resources and configurations that can be deployed",
            "Audit deployment logs for unusual parameter values and template execution errors",
        ],
        "cwe_ids": ["CWE-94", "CWE-74"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A self-service portal allows developers to deploy VMs by providing a 'ProjectName' "
            "parameter used in an ARM template. An attacker provides a malicious string that "
            "uses the 'listKeys()' function to output the Storage Account key in the "
            "template's output block, which is then visible in the deployment history."
        ),
        "references": [
            "https://learn.microsoft.com/en-us/azure/azure-resource-manager/templates/overview",
            "https://blog.netspi.com/azure-arm-template-injection/",
        ],
        "tags": ["azure", "arm-templates", "iac", "injection"],
    },
    {
        "slug": "s3-bucket-policy-notprincipal-abuse",
        "title": "S3 Bucket Policy NotPrincipal Misconfiguration",
        "category_slug": "cloud",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["AWS"],
        "description": (
            "The 'NotPrincipal' element in an S3 bucket policy is used to specify all "
            "principals EXCEPT those listed. If used in an 'Allow' statement (which is "
            "highly discouraged), it grants access to every identity in the world EXCEPT "
            "the ones specified. Even if used in a 'Deny' statement, if not combined "
            "properly with other conditions, it can lead to unintended access for "
            "unauthenticated users or external AWS accounts."
        ),
        "impact": (
            "Misconfiguration of 'NotPrincipal' can result in public exposure of S3 buckets "
            "or unauthorized access from any AWS account. This is a common cause of "
            "large-scale data breaches in cloud environments."
        ),
        "mitigations": [
            "Never use 'NotPrincipal' in an 'Allow' statement",
            "When using 'NotPrincipal' in a 'Deny' statement, always include a condition that checks for the local Account ID",
            "Prefer using 'Principal' with specific IAM ARNs for granting access",
            "Enable 'Block Public Access' at the bucket and account level to prevent accidental exposure",
            "Use IAM Access Analyzer to detect and remediate overly permissive bucket policies",
        ],
        "cwe_ids": ["CWE-732", "CWE-285"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An administrator tries to restrict a bucket to only their 'AdminRole' using "
            "a 'Deny' policy with 'NotPrincipal: AdminRole'. However, they forget to "
            "exclude the account root. An attacker discovers that the bucket is "
            "actually accessible to any authenticated AWS user from any account "
            "because the 'Allow' statement from another policy still applies."
        ),
        "references": [
            "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notprincipal.html",
            "https://cloudsplaining.readthedocs.io/en/latest/iam_report_details/not_principal.html",
        ],
        "tags": ["aws", "s3", "bucket-policy", "iam"],
    },
    {
        "slug": "gcp-cloud-build-service-account-privesc",
        "title": "GCP Cloud Build Service Account Privilege Escalation",
        "category_slug": "cloud",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["GCP"],
        "description": (
            "By default, GCP Cloud Build uses a project-specific service account that often "
            "has the 'Editor' role. If an attacker can trigger a build (e.g., by committing "
            "to a repo or calling the 'builds.create' API), they can execute arbitrary "
            "commands within the build environment. Using the 'Editor' permissions, the "
            "attacker can exfiltrate data, create new IAM users, or modify project infrastructure."
        ),
        "impact": (
            "Compromising the Cloud Build service account provides a direct path to full "
            "project compromise. Since the build environment is trusted, an attacker can "
            "bypass many perimeter defenses and pivot deeper into the GCP environment."
        ),
        "mitigations": [
            "Use user-specified service accounts for Cloud Build instead of the default 'Editor' account",
            "Apply the principle of least privilege to the service account used by Cloud Build",
            "Restrict the 'cloudbuild.builds.create' permission to only authorized users and systems",
            "Monitor Cloud Build logs for unusual build steps or network exfiltration attempts",
            "Use 'VPC Service Controls' to limit the network reach of the Cloud Build environment",
        ],
        "cwe_ids": ["CWE-269", "CWE-912"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker gains access to a developer's GitHub account and pushes a malicious "
            "'cloudbuild.yaml' file. The GCP Cloud Build trigger automatically executes the "
            "file, which uses the default service account's 'Editor' rights to create a "
            "new administrative service account for the attacker's persistence."
        ),
        "references": [
            "https://cloud.google.com/build/docs/securing-builds/configure-access-control",
            "https://rhinosecuritylabs.com/gcp/privilege-escalation-google-cloud-platform-part-2/",
        ],
        "tags": ["gcp", "cloud-build", "ci-cd", "privilege-escalation"],
    },
]
