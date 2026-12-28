// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Node
// SPDX-License-Identifier: Apache-2.0

//! Shield policy integration for Chain8:Node - step 5 is the only gate.

/// The Shield engine used by the service state.
pub use sentin8::shield::PolicyEngine as Engine;

/// Evaluate the live policy decision for one request.
pub use sentin8::shield::runtime::require_policy as require;
