import LocalAuthentication
import SwiftUI

enum BiometricHelper {
    static func availableTypeName() -> String {
        let ctx = LAContext()
        var err: NSError?
        guard ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &err) else {
            return "设备未设置锁屏密码/生物识别"
        }
        switch ctx.biometryType {
        case .touchID:
            return "Touch ID（指纹）/ 设备密码"
        case .faceID:
            return "Face ID（面容）/ 设备密码"
        case .opticID:
            return "Optic ID / 设备密码"
        default:
            return "设备锁屏密码"
        }
    }

    static func iconName() -> String {
        let ctx = LAContext()
        var err: NSError?
        _ = ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err)
        switch ctx.biometryType {
        case .touchID:
            return "touchid"
        case .faceID:
            return "faceid"
        default:
            return "lock.shield"
        }
    }

    static func authenticate(reason: String, completion: @escaping (Bool, String?) -> Void) {
        let ctx = LAContext()
        ctx.localizedCancelTitle = "取消"
        var err: NSError?
        guard ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &err) else {
            completion(false, err?.localizedDescription ?? "设备未设置指纹、面容或锁屏密码")
            return
        }
        ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, authErr in
            DispatchQueue.main.async {
                if success {
                    completion(true, nil)
                } else {
                    completion(false, authErr?.localizedDescription)
                }
            }
        }
    }
}

struct LockOverlayView: View {
    let isAuthenticating: Bool
    let errorMessage: String?
    let onUnlockTap: () -> Void

    var body: some View {
        ZStack {
            Rectangle()
                .fill(.ultraThinMaterial)
                .ignoresSafeArea()

            VStack(spacing: 20) {
                Image(systemName: BiometricHelper.iconName())
                    .font(.system(size: 56, weight: .light))
                    .foregroundStyle(Color.accentColor)

                VStack(spacing: 6) {
                    Text("Cealer 浏览器已锁定")
                        .font(.title3.weight(.semibold))
                    Text("使用 \(BiometricHelper.availableTypeName()) 解锁")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }

                if let msg = errorMessage, !msg.isEmpty {
                    Text(msg)
                        .font(.caption)
                        .foregroundStyle(.red)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 32)
                }

                Button(action: onUnlockTap) {
                    HStack(spacing: 8) {
                        if isAuthenticating {
                            ProgressView().controlSize(.small)
                        } else {
                            Image(systemName: BiometricHelper.iconName())
                        }
                        Text(isAuthenticating ? "正在验证..." : "点击解锁")
                    }
                    .frame(minWidth: 160)
                    .padding(.vertical, 4)
                }
                .buttonStyle(.borderedProminent)
                .disabled(isAuthenticating)
            }
            .padding(32)
            .background(
                RoundedRectangle(cornerRadius: 24, style: .continuous)
                    .fill(Color(uiColor: .secondarySystemBackground).opacity(0.92))
            )
            .shadow(color: .black.opacity(0.12), radius: 24, y: 8)
            .padding(24)
        }
    }
}
